package main

import (
	"encoding/base32"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/patrickmn/go-cache"
	"github.com/pquerna/otp/totp"
)

func testTOTPCode(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, at)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func TestWorkingdirTOTPChallenge(t *testing.T) {
	root := t.TempDir()
	conn := fakeConn{user: "alice"}
	dir := filepath.Join(root, conn.User())
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	secret := base32.StdEncoding.EncodeToString([]byte(t.Name()))
	if err := os.WriteFile(filepath.Join(dir, "totp"), []byte(secret+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	auth := newTOTPAuthenticator(&workdingdirFactory{root: root, noCheckPerm: true})
	for _, tc := range []struct {
		name string
		code string
		want error
	}{
		{"wrong code", "invalid", errInvalidTOTP},
		{"valid code", testTOTPCode(t, secret, time.Now()), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			up, err := auth.challenge(conn, func(_, _, question string, echo bool) (string, error) {
				calls++
				if calls > 1 || question == "" || echo {
					t.Fatal("expected a single non-echoing code prompt")
				}
				return tc.code, nil
			})
			if calls != 1 || !errors.Is(err, tc.want) {
				t.Fatalf("got %d prompts, error %v; want one prompt, error %v", calls, err, tc.want)
			}
			if tc.want != nil && up != nil {
				t.Fatal("a failed challenge returned an upstream")
			}
			if tc.want == nil && up.GetRetryCurrentPlugin().GetMeta()["totp"] != "checked" {
				t.Fatal("a valid code did not advance to the next authentication method")
			}
		})
	}
}

func TestWorkingdirTOTPFailureWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		auth := totpAuthenticator{history: cache.New(totpFailureWindow, 0)}
		secret := base32.StdEncoding.EncodeToString([]byte(t.Name()))
		for i := range 5 {
			if i == 1 {
				time.Sleep(time.Minute)
			}
			if err := auth.verify("alice", "invalid", secret); !errors.Is(err, errInvalidTOTP) {
				t.Fatalf("failure %d: got %v, want invalid code", i+1, err)
			}
		}
		time.Sleep(4*time.Minute - time.Nanosecond)
		code := testTOTPCode(t, secret, time.Now())
		if err := auth.verify("alice", code, secret); !errors.Is(err, errThrottledTOTP) {
			t.Fatalf("valid code during lockout: got %v, want throttled", err)
		}
		if err := auth.verify("bob", code, secret); err != nil {
			t.Fatalf("another user was blocked: %v", err)
		}
		time.Sleep(time.Nanosecond)
		if err := auth.verify("alice", code, secret); err != nil {
			t.Fatalf("oldest failure expired but login failed: %v", err)
		}
	})
}

func TestWorkingdirTOTPReplay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		auth := totpAuthenticator{history: cache.New(totpFailureWindow, 0)}
		secret := base32.StdEncoding.EncodeToString([]byte(t.Name()))
		code := testTOTPCode(t, secret, time.Now().Add(30*time.Second))
		results := make(chan error, 2)
		for range 2 {
			go func() { results <- auth.verify("alice", code, secret) }()
		}
		first, second := <-results, <-results
		if first != nil {
			first, second = second, first
		}
		if first != nil || !errors.Is(second, errInvalidTOTP) {
			t.Fatalf("simultaneous use returned (%v, %v), want one success and one rejection", first, second)
		}
		if err := auth.verify("alice", testTOTPCode(t, secret, time.Now()), secret); err != nil {
			t.Fatalf("different valid code rejected: %v", err)
		}
		time.Sleep(time.Minute)
		if err := auth.verify("alice", " "+code+" ", secret); !errors.Is(err, errInvalidTOTP) {
			t.Fatalf("reused code still within clock skew: got %v, want rejection", err)
		}
	})
}
