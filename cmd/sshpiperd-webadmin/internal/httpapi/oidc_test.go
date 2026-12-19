package httpapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func TestOIDCAuthorization(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	issuer := httptest.NewTLSServer(mux)
	t.Cleanup(issuer.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": issuer.URL, "jwks_uri": issuer.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"ES256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey}}})
	})
	ctx := oidc.ClientContext(t.Context(), issuer.Client())
	auth, err := NewOIDCAuth(ctx, issuer.URL, "dashboard", "admins", false)
	if err != nil {
		t.Fatal(err)
	}
	agg := newAgg(t, startStub(t, "i1", nil))
	handler := New(agg, Options{AllowKill: true, OIDC: auth})
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(s jose.Signer, overrides map[string]any) string {
		t.Helper()
		claims := map[string]any{
			"iss": issuer.URL, "aud": "dashboard", "sub": "user", "exp": time.Now().Add(time.Hour).Unix(),
		}
		for k, v := range overrides {
			claims[k] = v
		}
		token, err := jwt.Signed(s).Claims(claims).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	request := func(h http.Handler, method, path, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set("X-Forwarded-Groups", "admins") // Never a source of authorization.
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	admin := sign(signer, map[string]any{"groups": []string{"viewers", "admins"}})
	t.Run("stream deadline matches token expiry", func(t *testing.T) {
		expiry := time.Now().Add(time.Hour).Truncate(time.Second)
		token := sign(signer, map[string]any{"exp": expiry.Unix()})
		h := auth.authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if deadline, ok := r.Context().Deadline(); !ok || !deadline.Equal(expiry) {
				t.Errorf("request deadline %v, want %v", deadline, expiry)
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		if w := request(h, "GET", "/api/v1/sessions/i1/k/stream", token); w.Code != http.StatusNoContent {
			t.Fatalf("stream request status %d", w.Code)
		}
	})
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: otherKey}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, token := range map[string]string{
		"missing": "", "malformed": "invalid",
		"untrusted key": sign(otherSigner, map[string]any{"groups": []string{"admins"}}),
		"no issuer":     sign(signer, map[string]any{"iss": nil}),
		"wrong issuer":  sign(signer, map[string]any{"iss": "https://other.invalid"}),
		"wrong client":  sign(signer, map[string]any{"aud": "other"}),
		"wrong party":   sign(signer, map[string]any{"azp": "other"}),
		"uppercase azp": sign(signer, map[string]any{"aud": []string{"dashboard", "other"}, "AZP": "dashboard"}),
		"expired":       sign(signer, map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}),
	} {
		t.Run(name, func(t *testing.T) {
			for _, target := range []struct{ method, path string }{
				{"GET", "/"}, {"GET", "/api/v1/sessions/i1/k/stream"}, {"DELETE", "/api/v1/sessions/i1/k"},
			} {
				w := request(handler, target.method, target.path, token)
				if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != "Bearer" {
					t.Errorf("%s %s: expected Bearer challenge, got %d", target.method, target.path, w.Code)
				}
			}
		})
	}
	readOnlyAuth, err := NewOIDCAuth(ctx, issuer.URL, "dashboard", "", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name    string
		h       http.Handler
		token   string
		canKill bool
	}{
		{"admin", handler, admin, true},
		{"viewer", handler, sign(signer, map[string]any{"groups": []string{"admins-readonly"}}), false},
		{"wrong case groups", handler, sign(signer, map[string]any{"Groups": []string{"admins"}}), false},
		{"case-distinct claims", handler, sign(signer, map[string]any{"groups": []string{"viewers"}, "Groups": []string{"admins"}, "AZP": "other"}), false},
		{"no groups", handler, sign(signer, nil), false},
		{"no kill group configured", New(agg, Options{AllowKill: true, OIDC: readOnlyAuth}), admin, false},
		{"global read-only", New(agg, Options{AllowKill: false, OIDC: auth}), admin, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := request(tt.h, "GET", "/api/v1/version", tt.token)
			var version struct {
				AllowKill *bool `json:"allow_kill"`
			}
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &version) != nil || version.AllowKill == nil || *version.AllowKill != tt.canKill {
				t.Fatalf("unexpected capabilities: %d %s", w.Code, w.Body)
			}
			w = request(tt.h, "DELETE", "/api/v1/sessions/i1/k", tt.token)
			want := http.StatusForbidden
			if tt.canKill {
				want = http.StatusOK
			}
			if w.Code != want {
				t.Errorf("DELETE status %d, want %d", w.Code, want)
			}
		})
	}
}

func TestOIDCConfiguration(t *testing.T) {
	for _, config := range [][3]string{
		{"", "", ""},
		{"", "", "admins"},
		{"", "dashboard", ""},
		{"https://issuer.invalid", "", ""},
		{"http://issuer.invalid", "dashboard", "admins"},
	} {
		if _, err := NewOIDCAuth(t.Context(), config[0], config[1], config[2], false); err == nil {
			t.Errorf("accepted incomplete or insecure config %q", config)
		}
	}
}

func TestDisableJWTCheck(t *testing.T) {
	auth, err := NewOIDCAuth(t.Context(), "", "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	h := New(nil, Options{OIDC: auth})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/version", nil))
	if w.Code != http.StatusOK {
		t.Errorf("explicit opt-out: got %d, want 200", w.Code)
	}
	for _, config := range [][3]string{
		{"https://issuer.invalid", "", ""},
		{"", "dashboard", ""},
		{"", "", "admins"},
	} {
		if _, err := NewOIDCAuth(t.Context(), config[0], config[1], config[2], true); err == nil {
			t.Errorf("accepted JWT opt-out with OIDC config %q", config)
		}
	}
}
