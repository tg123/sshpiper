package skel

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/tg123/sshpiper/libplugin"
	"golang.org/x/crypto/ssh"
)

type SkelPlugin struct {
	listPipe func(libplugin.ConnMetadata) ([]SkelPipe, error)
}

func NewSkelPlugin(listPipe func(libplugin.ConnMetadata) ([]SkelPipe, error)) *SkelPlugin {
	return &SkelPlugin{
		listPipe: listPipe,
	}
}

type SkelPipe interface {
	From() []SkelPipeFrom
}

type SkelPipeFrom interface {
	MatchConn(conn libplugin.ConnMetadata) (SkelPipeTo, error)
}

type SkelPipeFromPassword interface {
	SkelPipeFrom

	TestPassword(conn libplugin.ConnMetadata, password []byte) (bool, error)
}

type SkelPipeFromPublicKey interface {
	SkelPipeFrom

	AuthorizedKeys(conn libplugin.ConnMetadata) ([]byte, error)
	TrustedUserCAKeys(conn libplugin.ConnMetadata) ([]byte, error)
}

type SkelPipeTo interface {
	Host(conn libplugin.ConnMetadata) string
	User(conn libplugin.ConnMetadata) string
	KnownHosts(conn libplugin.ConnMetadata) ([]byte, error)
}

type SkelPipeToPassword interface {
	SkelPipeTo

	OverridePassword(conn libplugin.ConnMetadata) ([]byte, error)
}

type SkelPipeToPrivateKey interface {
	SkelPipeTo

	PrivateKey(conn libplugin.ConnMetadata) ([]byte, []byte, error)
}

func (p *SkelPlugin) CreateConfig() *libplugin.SshPiperPluginConfig {
	return &libplugin.SshPiperPluginConfig{
		NextAuthMethodsCallback: p.SupportedMethods,
		PasswordCallback:        p.PasswordCallback,
		PublicKeyCallback:       p.PublicKeyCallback,
	}
}

// Lookup checks route ownership without reading keys or testing credentials.
func (p *SkelPlugin) Lookup(conn *libplugin.ConnMeta) (libplugin.RouteDecision, error) {
	pipes, err := p.listPipe(conn)
	if err != nil {
		return libplugin.RouteDecision_DENY, err
	}
	for _, pipe := range pipes {
		for _, from := range pipe.From() {
			to, err := from.MatchConn(conn)
			if err != nil {
				return libplugin.RouteDecision_DENY, err
			}
			if to != nil {
				return libplugin.RouteDecision_CLAIM, nil
			}
		}
	}
	return libplugin.RouteDecision_NO_MATCH, nil
}

func (p *SkelPlugin) SupportedMethods(conn libplugin.ConnMetadata) ([]string, error) {
	set := make(map[string]bool)
	pipes, err := p.listPipe(conn)
	if err != nil {
		return nil, err
	}
	for _, pipe := range pipes {
		for _, from := range pipe.From() {

			switch from.(type) {
			case SkelPipeFromPublicKey:
				set["publickey"] = true
			default:
				set["password"] = true
			}

			if len(set) == 2 {
				break
			}
		}
	}

	var methods []string
	for k := range set {
		methods = append(methods, k)
	}

	return methods, nil
}

func (p *SkelPlugin) match(conn libplugin.ConnMetadata, verify func(SkelPipeFrom) (bool, error)) (SkelPipeFrom, SkelPipeTo, error) {
	pipes, err := p.listPipe(conn)
	if err != nil {
		return nil, nil, err
	}

	for _, pipe := range pipes {
		for _, from := range pipe.From() {

			to, err := from.MatchConn(conn)
			if err != nil {
				return nil, nil, err
			}

			if to == nil {
				continue
			}

			ok, err := verify(from)
			if err != nil {
				return nil, nil, err
			}

			if ok {
				return from, to, nil
			}
		}
	}

	return nil, nil, fmt.Errorf("no matching pipe for username [%v] found", conn.User())
}

func (p *SkelPlugin) PasswordCallback(conn libplugin.ConnMetadata, password []byte) (*libplugin.Upstream, error) {
	_, to, err := p.match(conn, func(from SkelPipeFrom) (bool, error) {
		frompass, ok := from.(SkelPipeFromPassword)

		if !ok {
			return false, nil
		}

		return frompass.TestPassword(conn, password)
	})
	if err != nil {
		return nil, err
	}

	u, err := p.createUpstream(conn, to, password)
	if err != nil {
		return nil, err
	}

	return u, nil
}

func (p *SkelPlugin) PublicKeyCallback(conn libplugin.ConnMetadata, publicKey []byte) (*libplugin.Upstream, error) {
	pubKey, err := ssh.ParsePublicKey(publicKey)
	if err != nil {
		// sshpiperd may accept key types that golang.org/x/crypto does not
		// implement yet, e.g. ssh-mldsa44-ed25519, after verifying the
		// client's signature itself. Such keys can still be matched by their
		// raw encoding, but certificates cannot be validated here.
		if keyType, ok := wireKeyType(publicKey); !ok || strings.Contains(keyType, "-cert") {
			return nil, err
		}
		pubKey = nil
	}

	pkcert, isCert := pubKey.(*ssh.Certificate)
	if isCert {
		// ensure cert is valid first

		if pkcert.CertType != ssh.UserCert {
			return nil, fmt.Errorf("only user certificates are supported, cert type: %v", pkcert.CertType)
		}

		certChecker := ssh.CertChecker{}
		if err := certChecker.CheckCert(conn.User(), pkcert); err != nil {
			return nil, err
		}
	}

	_, to, err := p.match(conn, func(from SkelPipeFrom) (bool, error) {
		// verify public key
		fromPubKey, ok := from.(SkelPipeFromPublicKey)
		if !ok {
			return false, nil
		}

		verified := false

		if isCert {
			rest, err := fromPubKey.TrustedUserCAKeys(conn)
			if err != nil {
				return false, err
			}

			var trustedca ssh.PublicKey
			for len(rest) > 0 {
				trustedca, _, _, rest, err = ssh.ParseAuthorizedKey(rest)
				if err != nil {
					return false, err
				}

				if subtle.ConstantTimeCompare(trustedca.Marshal(), pkcert.SignatureKey.Marshal()) == 1 {
					verified = true
					break
				}
			}
		} else {
			authorizedKeys, err := fromPubKey.AuthorizedKeys(conn)
			if err != nil {
				return false, err
			}

			verified = authorizedKeysContain(authorizedKeys, publicKey)
		}

		return verified, nil
	})
	if err != nil {
		return nil, err
	}

	u, err := p.createUpstream(conn, to, nil)
	if err != nil {
		return nil, err
	}

	return u, nil
}

func (p *SkelPlugin) createUpstream(conn libplugin.ConnMetadata, to SkelPipeTo, originalPassword []byte) (*libplugin.Upstream, error) {
	host, port, err := libplugin.SplitHostPortForSSH(to.Host(conn))
	if err != nil {
		return nil, err
	}

	user := to.User(conn)
	if user == "" {
		user = conn.User()
	}

	u := &libplugin.Upstream{
		Uri:      fmt.Sprintf("tcp://%v", net.JoinHostPort(host, strconv.Itoa(port))),
		UserName: user,
	}

	data, err := to.KnownHosts(conn)
	if err != nil {
		return nil, err
	}
	u.KnownHostsData = data

	switch to := to.(type) {
	case SkelPipeToPassword:
		overridepassword, err := to.OverridePassword(conn)
		if err != nil {
			return nil, err
		}

		if overridepassword != nil {
			u.Auth = libplugin.CreatePasswordAuth(overridepassword)
		} else {
			u.Auth = libplugin.CreatePasswordAuth(originalPassword)
		}

	case SkelPipeToPrivateKey:
		priv, cert, err := to.PrivateKey(conn)
		if err != nil {
			return nil, err
		}

		u.Auth = libplugin.CreatePrivateKeyAuth(priv, cert)
	default:
		return nil, fmt.Errorf("pipe to does not support any auth method")
	}

	return u, err
}

// authorizedKeysContain reports whether publicKey, in SSH wire format, is
// listed in authorizedKeys. Lines whose key type golang.org/x/crypto cannot
// parse, such as ssh-mldsa44-ed25519, are compared by their raw encoding, and
// malformed lines are skipped like OpenSSH does. Such lines are also skipped
// when they carry options (from=, command=, restrict, ...), since they cannot
// be enforced here.
func authorizedKeysContain(authorizedKeys, publicKey []byte) bool {
	for _, line := range bytes.Split(authorizedKeys, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}

		if key, _, _, _, err := ssh.ParseAuthorizedKey(line); err == nil {
			if subtle.ConstantTimeCompare(key.Marshal(), publicKey) == 1 {
				return true
			}
			continue
		}

		blob, hasOptions, ok := parseUnknownAuthorizedKey(string(line))
		if ok && !hasOptions && subtle.ConstantTimeCompare(blob, publicKey) == 1 {
			return true
		}
	}

	return false
}

// parseUnknownAuthorizedKey parses an authorized_keys line of the form
// "[options] type base64-blob [comment]" without interpreting the key, and
// returns the blob and whether an options field is present. Like
// ssh.ParseAuthorizedKey, the line is first read as "type blob comment" and
// otherwise as a quote-aware options field up to the first unquoted space or
// tab, followed by "type blob comment".
func parseUnknownAuthorizedKey(line string) (blob []byte, hasOptions, ok bool) {
	if blob, ok := parseKeyTypeAndBlob(line); ok {
		return blob, false, true
	}

	end := -1
	inQuote := false
	for i := 0; i < len(line) && end < 0; i++ {
		switch c := line[i]; {
		case !inQuote && (c == ' ' || c == '\t'):
			end = i
		case c == '"' && (i == 0 || line[i-1] != '\\'):
			inQuote = !inQuote
		}
	}
	if end < 0 {
		return nil, false, false
	}

	blob, ok = parseKeyTypeAndBlob(line[end:])
	return blob, true, ok
}

// parseKeyTypeAndBlob parses "type base64-blob [comment]" and checks that the
// blob encodes a key of the stated type.
func parseKeyTypeAndBlob(s string) ([]byte, bool) {
	fields := strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '\t' })
	if len(fields) < 2 {
		return nil, false
	}

	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return nil, false
	}

	if keyType, ok := wireKeyType(blob); !ok || keyType != fields[0] {
		return nil, false
	}

	return blob, true
}

// wireKeyType returns the key type name that prefixes an SSH wire format key.
func wireKeyType(blob []byte) (string, bool) {
	var w struct {
		Type string
		Rest []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(blob, &w); err != nil || w.Type == "" {
		return "", false
	}
	return w.Type, true
}
