package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

type killGroupMemberKey struct{}

type OIDCAuth struct {
	verifier  *oidc.IDTokenVerifier
	clientID  string
	killGroup string
}

// NewOIDCAuth requires a trusted issuer unless JWT checks are explicitly disabled.
func NewOIDCAuth(ctx context.Context, issuer, clientID, killGroup string, disableJWTCheck bool) (*OIDCAuth, error) {
	if disableJWTCheck {
		if issuer != "" || clientID != "" || killGroup != "" {
			return nil, fmt.Errorf("--disable-jwt-check cannot be combined with --oidc-issuer-url, --oidc-client-id, or --kill-group")
		}
		return nil, nil
	}
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.TrimSpace(clientID) == "" {
		return nil, fmt.Errorf("OIDC requires an HTTPS --oidc-issuer-url and a nonempty --oidc-client-id")
	}
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, fmt.Errorf("discover OIDC provider: %w", err)
	}
	return &OIDCAuth{
		verifier:  provider.VerifierContext(ctx, &oidc.Config{ClientID: clientID}),
		clientID:  clientID,
		killGroup: killGroup,
	}, nil
}

func (a *OIDCAuth) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		member, expiry, valid := a.verify(r)
		if !valid {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeError(w, http.StatusUnauthorized, "valid OIDC ID token required")
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), expiry)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, killGroupMemberKey{}, member)))
	})
}

func (a *OIDCAuth) verify(r *http.Request) (killGroupMember bool, expiry time.Time, authenticated bool) {
	scheme, raw, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || raw == "" || len(r.Header.Values("Authorization")) != 1 {
		return false, time.Time{}, false
	}
	token, err := a.verifier.Verify(r.Context(), raw)
	if err != nil || token.Subject == "" {
		return false, time.Time{}, false
	}
	// OIDC claim names are case-sensitive, unlike JSON matching against struct fields.
	var claims map[string]json.RawMessage
	if err := token.Claims(&claims); err != nil {
		return false, time.Time{}, false
	}
	var party string
	if raw, ok := claims["azp"]; ok && json.Unmarshal(raw, &party) != nil {
		return false, time.Time{}, false
	}
	if (party != "" || len(token.Audience) > 1) && party != a.clientID {
		return false, time.Time{}, false
	}
	var groups []string
	if raw, ok := claims["groups"]; ok && json.Unmarshal(raw, &groups) != nil {
		return false, time.Time{}, false
	}
	return a.killGroup != "" && slices.Contains(groups, a.killGroup), token.Expiry, true
}
