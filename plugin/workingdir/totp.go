package main

import (
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/patrickmn/go-cache"
	"github.com/pquerna/otp/totp"
	"github.com/tg123/sshpiper/libplugin"
)

const (
	totpFailureLimit  = 5
	totpFailureWindow = 5 * time.Minute

	// totp.Validate accepts the previous, current and next 30-second periods.
	totpReplayWindow = 3 * 30 * time.Second
)

var (
	errInvalidTOTP   = errors.New("invalid or already used authentication code")
	errThrottledTOTP = errors.New("too many failed authentication codes")
)

type totpAuthenticator struct {
	factory *workdingdirFactory
	mu      sync.Mutex
	history *cache.Cache
}

func newTOTPAuthenticator(factory *workdingdirFactory) *totpAuthenticator {
	return &totpAuthenticator{factory: factory, history: cache.New(totpFailureWindow, totpFailureWindow)}
}

func (a *totpAuthenticator) challenge(conn libplugin.ConnMetadata, client libplugin.KeyboardInteractiveChallenge) (*libplugin.Upstream, error) {
	user := conn.User()
	dir, err := a.factory.userDir(user)
	if err != nil {
		return nil, err
	}
	w := workingdir{Path: dir, NoCheckPerm: a.factory.noCheckPerm}
	secret, err := w.Readfile("totp")
	if err != nil {
		return nil, err
	}
	code, err := client("", "", "Authentication code:", false)
	if err != nil {
		return nil, err
	}
	if err := a.verify(user, code, string(secret)); err != nil {
		return nil, err
	}
	return &libplugin.Upstream{
		Auth: libplugin.CreateRetryCurrentPluginAuth(map[string]string{"totp": "checked"}),
	}, nil
}

func (a *totpAuthenticator) verify(user, code, secret string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := time.Now()
	var failures []time.Time
	if entry, ok := a.history.Get(user); ok {
		failures = entry.([]time.Time)
		for len(failures) > 0 && now.Sub(failures[0]) >= totpFailureWindow {
			failures = failures[1:]
		}
	}
	if len(failures) >= totpFailureLimit {
		return errThrottledTOTP
	}

	code = strings.TrimSpace(code)
	if totp.Validate(code, secret) {
		// Valid usernames cannot contain ':', so replay keys are distinct from failure histories.
		key := user + ":" + code
		if _, used := a.history.Get(key); !used {
			a.history.Set(key, struct{}{}, totpReplayWindow)
			return nil
		}
	}
	a.history.SetDefault(user, append(failures, now))
	return errInvalidTOTP
}
