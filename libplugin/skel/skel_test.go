package skel

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"

	"github.com/tg123/sshpiper/libplugin"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type testConn struct {
	user string
	id   string
}

func (c testConn) User() string              { return c.user }
func (c testConn) RemoteAddr() string        { return "" }
func (c testConn) UniqueID() string          { return c.id }
func (c testConn) GetMeta(key string) string { return "" }

type testPipe struct {
	froms []SkelPipeFrom
}

func (p testPipe) From() []SkelPipeFrom { return p.froms }

type passwordFrom struct {
	to        SkelPipeTo
	password  []byte
	testError error
}

func (f *passwordFrom) MatchConn(conn libplugin.ConnMetadata) (SkelPipeTo, error) {
	return f.to, nil
}

func (f *passwordFrom) TestPassword(conn libplugin.ConnMetadata, password []byte) (bool, error) {
	if f.testError != nil {
		return false, f.testError
	}
	return bytes.Equal(password, f.password), nil
}

type nilPasswordFrom struct{}

func (nilPasswordFrom) MatchConn(libplugin.ConnMetadata) (SkelPipeTo, error) {
	return nil, nil
}

func (nilPasswordFrom) TestPassword(libplugin.ConnMetadata, []byte) (bool, error) {
	return true, nil
}

type matchErrFrom struct {
	err error
}

func (m matchErrFrom) MatchConn(libplugin.ConnMetadata) (SkelPipeTo, error) {
	return nil, m.err
}

func (m matchErrFrom) TestPassword(libplugin.ConnMetadata, []byte) (bool, error) {
	return false, m.err
}

type passwordToKnownHostsErr struct {
	passwordTo
	err error
}

func (t *passwordToKnownHostsErr) KnownHosts(libplugin.ConnMetadata) ([]byte, error) {
	return nil, t.err
}

func mustRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("unable to generate key: %v", err)
	}

	return key
}

type publicKeyFrom struct {
	to         SkelPipeTo
	authorized []byte
	trusted    []byte
	authErr    error
	trustedErr error
}

func (f *publicKeyFrom) MatchConn(conn libplugin.ConnMetadata) (SkelPipeTo, error) {
	return f.to, nil
}

func (f *publicKeyFrom) AuthorizedKeys(conn libplugin.ConnMetadata) ([]byte, error) {
	if f.authErr != nil {
		return nil, f.authErr
	}
	return f.authorized, nil
}

func (f *publicKeyFrom) TrustedUserCAKeys(conn libplugin.ConnMetadata) ([]byte, error) {
	if f.trustedErr != nil {
		return nil, f.trustedErr
	}
	return f.trusted, nil
}

type passwordTo struct {
	host       string
	user       string
	knownHosts []byte
	override   []byte
}

func (t *passwordTo) Host(conn libplugin.ConnMetadata) string { return t.host }
func (t *passwordTo) User(conn libplugin.ConnMetadata) string { return t.user }

func (t *passwordTo) KnownHosts(conn libplugin.ConnMetadata) ([]byte, error) {
	return t.knownHosts, nil
}

func (t *passwordTo) OverridePassword(conn libplugin.ConnMetadata) ([]byte, error) {
	return t.override, nil
}

type privateKeyTo struct {
	host       string
	user       string
	knownHosts []byte
	priv       []byte
	cert       []byte
	err        error
}

func (t *privateKeyTo) Host(conn libplugin.ConnMetadata) string { return t.host }
func (t *privateKeyTo) User(conn libplugin.ConnMetadata) string { return t.user }

func (t *privateKeyTo) KnownHosts(conn libplugin.ConnMetadata) ([]byte, error) {
	return t.knownHosts, nil
}

func (t *privateKeyTo) PrivateKey(conn libplugin.ConnMetadata) ([]byte, []byte, error) {
	if t.err != nil {
		return nil, nil, t.err
	}
	return t.priv, t.cert, nil
}

func TestSupportedMethodsReturnsPasswordAndPublickey(t *testing.T) {
	p := NewSkelPlugin(func(conn libplugin.ConnMetadata) ([]SkelPipe, error) {
		return []SkelPipe{
			testPipe{froms: []SkelPipeFrom{&passwordFrom{to: &passwordTo{}}}},
			testPipe{froms: []SkelPipeFrom{&publicKeyFrom{to: &privateKeyTo{}}}},
		}, nil
	})

	methods, err := p.SupportedMethods(testConn{user: "user", id: "id"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	found := make(map[string]bool)
	for _, m := range methods {
		found[m] = true
	}

	if !found["password"] || !found["publickey"] {
		t.Fatalf("expected both password and publickey methods, got %v", methods)
	}
}

func TestPasswordCallbackUsesOriginalPassword(t *testing.T) {
	conn := testConn{user: "bob", id: "pass-id"}
	target := &passwordTo{host: "target.example:2022"}
	from := &passwordFrom{to: target, password: []byte("secret")}

	p := NewSkelPlugin(func(conn libplugin.ConnMetadata) ([]SkelPipe, error) {
		return []SkelPipe{testPipe{froms: []SkelPipeFrom{from}}}, nil
	})

	up, err := p.PasswordCallback(conn, []byte("secret"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if up.GetOrGenerateUri() != "tcp://target.example:2022" {
		t.Fatalf("unexpected upstream target %s", up.GetOrGenerateUri())
	}

	if up.UserName != "bob" {
		t.Fatalf("expected username fallback to conn user, got %q", up.UserName)
	}

	pass := up.GetPassword()
	if pass == nil || pass.Password != "secret" {
		t.Fatalf("expected password auth with original password, got %#v", up.Auth)
	}
}

func TestPublicKeyCallbackCreatesUpstreamWithPrivateKeyAuth(t *testing.T) {
	conn := testConn{user: "alice", id: "pub-id"}

	key := mustRSAKey(t)

	pub, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("unable to create public key: %v", err)
	}

	target := &privateKeyTo{
		host: "example.com:2200",
		user: "upstream-user",
		priv: []byte("private-key"),
		cert: []byte("ca-cert"),
	}

	from := &publicKeyFrom{
		to:         target,
		authorized: ssh.MarshalAuthorizedKey(pub),
	}

	p := NewSkelPlugin(func(conn libplugin.ConnMetadata) ([]SkelPipe, error) {
		return []SkelPipe{testPipe{froms: []SkelPipeFrom{from}}}, nil
	})

	up, err := p.PublicKeyCallback(conn, pub.Marshal())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if up.GetOrGenerateUri() != "tcp://example.com:2200" {
		t.Fatalf("unexpected upstream target %s", up.GetOrGenerateUri())
	}

	if up.UserName != "upstream-user" {
		t.Fatalf("unexpected upstream user %q", up.UserName)
	}

	priv := up.GetPrivateKey()
	if priv == nil {
		t.Fatalf("expected private key auth, got %#v", up.Auth)
	}
	if !bytes.Equal(priv.PrivateKey, []byte("private-key")) || !bytes.Equal(priv.CaPublicKey, []byte("ca-cert")) {
		t.Fatalf("unexpected private key auth data: %+v", priv)
	}
}

func TestPasswordCallbackPropagatesKnownHostsData(t *testing.T) {
	key := mustRSAKey(t)

	pub, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("unable to create public key: %v", err)
	}

	host := "[127.0.0.1]:22"
	knownLine := knownhosts.Line([]string{host}, pub)

	target := &passwordTo{
		host:       host,
		knownHosts: []byte(knownLine),
	}
	from := &passwordFrom{to: target, password: []byte("secret")}

	conn := testConn{user: "bob", id: "verify-id"}

	p := NewSkelPlugin(func(libplugin.ConnMetadata) ([]SkelPipe, error) {
		return []SkelPipe{testPipe{froms: []SkelPipeFrom{from}}}, nil
	})

	up, err := p.PasswordCallback(conn, []byte("secret"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !bytes.Equal(up.KnownHostsData, []byte(knownLine)) {
		t.Fatalf("expected known_hosts data to be propagated on Upstream, got %q", up.KnownHostsData)
	}
}

func TestPasswordCallbackUsesOverridePassword(t *testing.T) {
	conn := testConn{user: "bob", id: "pass-id"}
	target := &passwordTo{host: "target.example:2022", override: []byte("override")}
	from := &passwordFrom{to: target, password: []byte("secret")}

	p := NewSkelPlugin(func(conn libplugin.ConnMetadata) ([]SkelPipe, error) {
		return []SkelPipe{testPipe{froms: []SkelPipeFrom{from}}}, nil
	})

	up, err := p.PasswordCallback(conn, []byte("secret"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	pass := up.GetPassword()
	if pass == nil || pass.Password != "override" {
		t.Fatalf("expected override password to be used, got %#v", up.Auth)
	}
}

func TestPasswordCallbackWrongPassword(t *testing.T) {
	conn := testConn{user: "bob", id: "pass-id"}
	from := &passwordFrom{to: &passwordTo{host: "target.example:2022"}, password: []byte("secret")}

	p := NewSkelPlugin(func(conn libplugin.ConnMetadata) ([]SkelPipe, error) {
		return []SkelPipe{testPipe{froms: []SkelPipeFrom{from}}}, nil
	})

	if _, err := p.PasswordCallback(conn, []byte("wrong")); err == nil {
		t.Fatalf("expected error for wrong password")
	}
}

func TestPasswordCallbackPropagatesTestError(t *testing.T) {
	conn := testConn{user: "bob", id: "pass-id"}
	from := &passwordFrom{to: &passwordTo{host: "target.example:2022"}, password: []byte("secret"), testError: fmt.Errorf("boom")}

	p := NewSkelPlugin(func(conn libplugin.ConnMetadata) ([]SkelPipe, error) {
		return []SkelPipe{testPipe{froms: []SkelPipeFrom{from}}}, nil
	})

	if _, err := p.PasswordCallback(conn, []byte("secret")); err == nil || !errors.Is(err, from.testError) {
		t.Fatalf("expected propagated error, got %v", err)
	}
}

func TestMatchConnSkipsNilTargets(t *testing.T) {
	conn := testConn{user: "bob", id: "pass-id"}

	valid := &passwordFrom{to: &passwordTo{host: "ok.example:22"}, password: []byte("secret")}

	p := NewSkelPlugin(func(conn libplugin.ConnMetadata) ([]SkelPipe, error) {
		return []SkelPipe{
			testPipe{froms: []SkelPipeFrom{nilPasswordFrom{}}},
			testPipe{froms: []SkelPipeFrom{valid}},
		}, nil
	})

	up, err := p.PasswordCallback(conn, []byte("secret"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if up.GetOrGenerateUri() != "tcp://ok.example:22" {
		t.Fatalf("expected to skip nil match and use next pipe, got %s", up.GetOrGenerateUri())
	}
}

func TestMatchConnErrorPropagates(t *testing.T) {
	conn := testConn{user: "bob", id: "pass-id"}
	expErr := errors.New("match error")

	p := NewSkelPlugin(func(conn libplugin.ConnMetadata) ([]SkelPipe, error) {
		return []SkelPipe{testPipe{froms: []SkelPipeFrom{matchErrFrom{err: expErr}}}}, nil
	})

	if _, err := p.PasswordCallback(conn, []byte("secret")); err == nil || !errors.Is(err, expErr) {
		t.Fatalf("expected match error propagation, got %v", err)
	}
}

func TestPublicKeyCallbackRejectsUnauthorizedKey(t *testing.T) {
	conn := testConn{user: "alice", id: "pub-id"}

	key := mustRSAKey(t)
	pub, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("unable to create public key: %v", err)
	}

	from := &publicKeyFrom{
		to:         &privateKeyTo{host: "example.com:2200", priv: []byte("test-private-key")},
		authorized: []byte(""),
	}

	p := NewSkelPlugin(func(conn libplugin.ConnMetadata) ([]SkelPipe, error) {
		return []SkelPipe{testPipe{froms: []SkelPipeFrom{from}}}, nil
	})

	if _, err := p.PublicKeyCallback(conn, pub.Marshal()); err == nil {
		t.Fatalf("expected unauthorized key to be rejected")
	}
}

func TestPublicKeyCallbackPrivateKeyError(t *testing.T) {
	conn := testConn{user: "alice", id: "pub-id"}

	key := mustRSAKey(t)
	pub, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("unable to create public key: %v", err)
	}

	expErr := errors.New("private key error")
	from := &publicKeyFrom{
		to:         &privateKeyTo{host: "example.com:2200", priv: []byte("test-private-key"), err: expErr},
		authorized: ssh.MarshalAuthorizedKey(pub),
	}

	p := NewSkelPlugin(func(conn libplugin.ConnMetadata) ([]SkelPipe, error) {
		return []SkelPipe{testPipe{froms: []SkelPipeFrom{from}}}, nil
	})

	if _, err := p.PublicKeyCallback(conn, pub.Marshal()); err == nil || !errors.Is(err, expErr) {
		t.Fatalf("expected private key error propagation, got %v", err)
	}
}

func TestPublicKeyCallbackAuthorizedKeysError(t *testing.T) {
	conn := testConn{user: "alice", id: "pub-id"}

	key := mustRSAKey(t)
	pub, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("unable to create public key: %v", err)
	}

	expErr := errors.New("authorized keys error")
	from := &publicKeyFrom{
		to:      &privateKeyTo{host: "example.com:2200", priv: []byte("test-private-key")},
		authErr: expErr,
	}

	p := NewSkelPlugin(func(conn libplugin.ConnMetadata) ([]SkelPipe, error) {
		return []SkelPipe{testPipe{froms: []SkelPipeFrom{from}}}, nil
	})

	if _, err := p.PublicKeyCallback(conn, pub.Marshal()); err == nil || !errors.Is(err, expErr) {
		t.Fatalf("expected authorized keys error propagation, got %v", err)
	}
}

func TestPublicKeyCallbackWithCertificate(t *testing.T) {
	conn := testConn{user: "alice", id: "cert-id"}

	caKey := mustRSAKey(t)
	caSigner, err := ssh.NewSignerFromKey(caKey)
	if err != nil {
		t.Fatalf("unable to create CA signer: %v", err)
	}

	userKey := mustRSAKey(t)
	userPub, err := ssh.NewPublicKey(&userKey.PublicKey)
	if err != nil {
		t.Fatalf("unable to create user pubkey: %v", err)
	}

	cert := &ssh.Certificate{
		Key:             userPub,
		CertType:        ssh.UserCert,
		KeyId:           "alice",
		ValidPrincipals: []string{conn.User()},
		ValidAfter:      0,
		ValidBefore:     ssh.CertTimeInfinity,
		SignatureKey:    caSigner.PublicKey(),
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatalf("unable to sign cert: %v", err)
	}

	from := &publicKeyFrom{
		to:      &privateKeyTo{host: "cert.example:2222", priv: []byte("test-private-key")},
		trusted: ssh.MarshalAuthorizedKey(caSigner.PublicKey()),
	}

	p := NewSkelPlugin(func(conn libplugin.ConnMetadata) ([]SkelPipe, error) {
		return []SkelPipe{testPipe{froms: []SkelPipeFrom{from}}}, nil
	})

	up, err := p.PublicKeyCallback(conn, cert.Marshal())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if up.GetOrGenerateUri() != "tcp://cert.example:2222" {
		t.Fatalf("unexpected upstream target %s", up.GetOrGenerateUri())
	}
}

func TestPublicKeyCallbackTrustedUserCAKeysError(t *testing.T) {
	conn := testConn{user: "alice", id: "cert-id"}

	caKey := mustRSAKey(t)
	caSigner, err := ssh.NewSignerFromKey(caKey)
	if err != nil {
		t.Fatalf("unable to create CA signer: %v", err)
	}

	userKey := mustRSAKey(t)
	userPub, err := ssh.NewPublicKey(&userKey.PublicKey)
	if err != nil {
		t.Fatalf("unable to create user pubkey: %v", err)
	}

	cert := &ssh.Certificate{
		Key:             userPub,
		CertType:        ssh.UserCert,
		KeyId:           "alice",
		ValidPrincipals: []string{conn.User()},
		ValidAfter:      0,
		ValidBefore:     ssh.CertTimeInfinity,
		SignatureKey:    caSigner.PublicKey(),
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatalf("unable to sign cert: %v", err)
	}

	expErr := errors.New("trusted ca error")
	from := &publicKeyFrom{
		to:         &privateKeyTo{host: "cert.example:2222", priv: []byte("test-private-key")},
		trustedErr: expErr,
	}

	p := NewSkelPlugin(func(conn libplugin.ConnMetadata) ([]SkelPipe, error) {
		return []SkelPipe{testPipe{froms: []SkelPipeFrom{from}}}, nil
	})

	if _, err := p.PublicKeyCallback(conn, cert.Marshal()); err == nil || !errors.Is(err, expErr) {
		t.Fatalf("expected trusted CA error propagation, got %v", err)
	}
}

func TestPublicKeyCallbackRejectsHostCertificate(t *testing.T) {
	conn := testConn{user: "alice", id: "cert-id"}

	caKey := mustRSAKey(t)
	caSigner, err := ssh.NewSignerFromKey(caKey)
	if err != nil {
		t.Fatalf("unable to create CA signer: %v", err)
	}

	userKey := mustRSAKey(t)
	userPub, err := ssh.NewPublicKey(&userKey.PublicKey)
	if err != nil {
		t.Fatalf("unable to create user pubkey: %v", err)
	}

	cert := &ssh.Certificate{
		Key:             userPub,
		CertType:        ssh.HostCert,
		KeyId:           "alice",
		ValidPrincipals: []string{"cert.example"},
		ValidAfter:      0,
		ValidBefore:     ssh.CertTimeInfinity,
		SignatureKey:    caSigner.PublicKey(),
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatalf("unable to sign cert: %v", err)
	}

	from := &publicKeyFrom{
		to: &privateKeyTo{host: "cert.example:2222", priv: []byte("test-private-key")},
	}

	p := NewSkelPlugin(func(conn libplugin.ConnMetadata) ([]SkelPipe, error) {
		return []SkelPipe{testPipe{froms: []SkelPipeFrom{from}}}, nil
	})

	if _, err := p.PublicKeyCallback(conn, cert.Marshal()); err == nil {
		t.Fatalf("expected host certificate to be rejected")
	}
}

func TestSupportedMethodsPropagatesError(t *testing.T) {
	expErr := fmt.Errorf("list failure")
	p := NewSkelPlugin(func(conn libplugin.ConnMetadata) ([]SkelPipe, error) {
		return nil, expErr
	})

	if _, err := p.SupportedMethods(testConn{user: "user", id: "id"}); err != expErr {
		t.Fatalf("expected error to propagate, got %v", err)
	}
}

func TestPasswordCallbackUsesTargetUser(t *testing.T) {
	conn := testConn{user: "orig", id: "id"}
	target := &passwordTo{host: "target.example:2022", user: "override"}
	from := &passwordFrom{to: target, password: []byte("pw")}

	p := NewSkelPlugin(func(conn libplugin.ConnMetadata) ([]SkelPipe, error) {
		return []SkelPipe{testPipe{froms: []SkelPipeFrom{from}}}, nil
	})

	up, err := p.PasswordCallback(conn, []byte("pw"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if up.UserName != "override" {
		t.Fatalf("expected user override, got %q", up.UserName)
	}
	if len(up.KnownHostsData) != 0 {
		t.Fatalf("expected empty known_hosts_data when target has none, got %q", up.KnownHostsData)
	}
}

func TestPasswordCallbackPropagatesKnownHostsError(t *testing.T) {
	conn := testConn{user: "bob", id: "pass-id"}
	expErr := errors.New("known hosts error")

	to := &passwordToKnownHostsErr{
		passwordTo: passwordTo{host: "target.example:2022"},
		err:        expErr,
	}
	from := &passwordFrom{to: to, password: []byte("secret")}

	p := NewSkelPlugin(func(libplugin.ConnMetadata) ([]SkelPipe, error) {
		return []SkelPipe{testPipe{froms: []SkelPipeFrom{from}}}, nil
	})

	if _, err := p.PasswordCallback(conn, []byte("secret")); err == nil || !errors.Is(err, expErr) {
		t.Fatalf("expected known hosts error propagation, got %v", err)
	}
}

// fakeUnknownKey returns a key in SSH wire format of an unimplemented type.
func fakeUnknownKey(t *testing.T, keyType string) []byte {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return ssh.Marshal(struct {
		Type string
		Key  []byte
	}{keyType, raw})
}

func authorizedLine(keyType string, blob []byte) string {
	return keyType + " " + base64.StdEncoding.EncodeToString(blob) + " comment\n"
}

func TestPublicKeyCallbackUnknownKeyType(t *testing.T) {
	const keyType = "test-key@example.org"
	conn := testConn{user: "alice", id: "pub-id"}
	plain := fakeUnknownKey(t, keyType)
	restricted := fakeUnknownKey(t, keyType)
	other := fakeUnknownKey(t, keyType)

	rsaPub, err := ssh.NewPublicKey(&mustRSAKey(t).PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	authorized := authorizedLine(keyType, other) +
		"# comment\n" +
		`from="127.0.0.1",command="echo a b" ` + authorizedLine(keyType, restricted) +
		authorizedLine(keyType, plain) +
		string(ssh.MarshalAuthorizedKey(rsaPub)) +
		"not a key\n" +
		authorizedLine(keyType, other)

	newPlugin := func() *SkelPlugin {
		from := &publicKeyFrom{
			to:         &privateKeyTo{host: "example.com:22", priv: []byte("k")},
			authorized: []byte(authorized),
		}
		return NewSkelPlugin(func(conn libplugin.ConnMetadata) ([]SkelPipe, error) {
			return []SkelPipe{testPipe{froms: []SkelPipeFrom{from}}}, nil
		})
	}

	for name, key := range map[string][]byte{
		"unknown type":             plain,
		"known type after unknown": rsaPub.Marshal(),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := newPlugin().PublicKeyCallback(conn, key); err != nil {
				t.Fatalf("expected key to be authorized: %v", err)
			}
		})
	}

	for name, key := range map[string][]byte{
		"unknown type with options": restricted,
		"unlisted unknown key":      fakeUnknownKey(t, keyType),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := newPlugin().PublicKeyCallback(conn, key); err == nil {
				t.Fatal("expected key to be rejected")
			}
		})
	}

	t.Run("unknown certificate", func(t *testing.T) {
		cert := fakeUnknownKey(t, keyType+"-cert")
		authorized := authorizedLine(keyType+"-cert", cert)
		from := &publicKeyFrom{to: &privateKeyTo{host: "example.com:22"}, authorized: []byte(authorized)}
		p := NewSkelPlugin(func(conn libplugin.ConnMetadata) ([]SkelPipe, error) {
			return []SkelPipe{testPipe{froms: []SkelPipeFrom{from}}}, nil
		})
		if _, err := p.PublicKeyCallback(conn, cert); err == nil {
			t.Fatal("expected unverifiable certificate to be rejected")
		}
	})
}

func TestAuthorizedKeysContainMLDSA(t *testing.T) {
	key, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	line := string(ssh.MarshalAuthorizedKey(pub))
	if authorizedKeysContain([]byte("restrict "+line), pub.Marshal()) {
		t.Fatal("authorized a restricted ML-DSA key without enforcing its options")
	}
	if !authorizedKeysContain([]byte(line), pub.Marshal()) {
		t.Fatal("rejected an unrestricted ML-DSA key")
	}
}

func TestAuthorizedKeysContainUnknownKeyTypeLineParsing(t *testing.T) {
	const keyType = "test-key@example.org"
	a := fakeUnknownKey(t, keyType)
	b := fakeUnknownKey(t, keyType)
	b64 := base64.StdEncoding.EncodeToString
	aLine := keyType + " " + b64(a)

	rsaPub, err := ssh.NewPublicKey(&mustRSAKey(t).PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name       string
		authorized string
		key        []byte
		want       bool
	}{
		{"key in quoted option", `command="echo ` + aLine + ` ignored" ` + keyType + " " + b64(b), a, false},
		{"listed key after quoted option", `command="echo ` + aLine + ` ignored" ` + keyType + " " + b64(b), b, false},
		{"key in escaped quoted option", `command="echo \"` + aLine + `\" x" ` + keyType + " " + b64(b), a, false},
		{"key in comment", keyType + " " + b64(b) + " comment " + aLine, a, false},
		{"listed key before comment", keyType + " " + b64(b) + " comment " + aLine, b, true},
		{"bare option", "restrict " + aLine, a, false},
		{"tab separated options", "no-pty,from=\"10.0.0.1\"\t" + aLine, a, false},
		{"no options", aLine + " comment", a, true},
		{"unterminated quote", `command="echo ` + aLine, a, false},
		{"bad base64", keyType + " !" + b64(a)[1:], a, false},
		{"mismatched type", "ssh-other " + b64(a), a, false},
		{"missing blob", keyType, a, false},
		{"malformed lines before valid", `command="echo ` + aLine + "\n" +
			keyType + " !" + b64(a)[1:] + "\n" +
			"ssh-other " + b64(a) + "\n" +
			keyType + "\n" +
			aLine, a, true},
		{"known type with options", `from="127.0.0.1",command="echo a b" ` + string(ssh.MarshalAuthorizedKey(rsaPub)), rsaPub.Marshal(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := authorizedKeysContain([]byte(tc.authorized), tc.key); got != tc.want {
				t.Fatalf("authorizedKeysContain() = %v, want %v", got, tc.want)
			}
		})
	}
}
