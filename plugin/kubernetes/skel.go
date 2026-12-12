package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"log/slog"
	"os"
	"regexp"

	"github.com/tg123/go-htpasswd"
	"github.com/tg123/sshpiper/libplugin"
	"github.com/tg123/sshpiper/libplugin/skel"
	piperv1beta1 "github.com/tg123/sshpiper/plugin/kubernetes/apis/sshpiper/v1beta1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type skelpipeWrapper struct {
	plugin *plugin

	pipe *piperv1beta1.Pipe
}

type skelpipeFromWrapper struct {
	plugin *plugin

	pipe *piperv1beta1.Pipe
	from *piperv1beta1.FromSpec
	to   *piperv1beta1.ToSpec
}

type skelpipePasswordWrapper struct {
	skelpipeFromWrapper
}

type skelpipePublicKeyWrapper struct {
	skelpipeFromWrapper
}

type skelpipeToWrapper struct {
	plugin *plugin

	pipe               *piperv1beta1.Pipe
	username           string
	to                 *piperv1beta1.ToSpec
	hostOverride       string
	skipKnownHosts     bool
	privateKeyOverride string
}

type skelpipeToPasswordWrapper struct {
	skelpipeToWrapper
}

type skelpipeToPrivateKeyWrapper struct {
	skelpipeToWrapper
}

func (s *skelpipeWrapper) From() []skel.SkelPipeFrom {
	var froms []skel.SkelPipeFrom
	for _, f := range s.pipe.Spec.From {

		w := &skelpipeFromWrapper{
			plugin: s.plugin,
			pipe:   s.pipe,
			from:   &f,
			to:     &s.pipe.Spec.To,
		}

		if f.AuthorizedKeysData != "" || f.AuthorizedKeysFile != "" || f.AuthorizedKeysSecret.Name != "" {
			froms = append(froms, &skelpipePublicKeyWrapper{
				skelpipeFromWrapper: *w,
			})
		} else if f.HtpasswdData == "" && f.HtpasswdFile == "" && !w.canPassThroughPassword() {
			slog.Error("skipping from entry: upstream credentials require downstream authorized keys or htpasswd", "namespace", s.pipe.Namespace, "pipe", s.pipe.Name, "username", f.Username)
		} else {
			froms = append(froms, &skelpipePasswordWrapper{
				skelpipeFromWrapper: *w,
			})
		}
	}
	return froms
}

func (s *skelpipeFromWrapper) canPassThroughPassword() bool {
	return s.to.PrivateKeySecret.Name == "" && s.to.PasswordSecret.Name == "" && !isKubectlExecEnabled(s.pipe)
}

func (s *skelpipeToWrapper) User(conn libplugin.ConnMetadata) string {
	return s.username
}

func (s *skelpipeToWrapper) Host(conn libplugin.ConnMetadata) string {
	if s.hostOverride != "" {
		return s.hostOverride
	}
	return s.to.Host
}

func (s *skelpipeToWrapper) KnownHosts(conn libplugin.ConnMetadata) ([]byte, error) {
	if s.skipKnownHosts {
		return nil, nil
	}
	return base64.StdEncoding.DecodeString(s.to.KnownHostsData)
}

func (s *skelpipeFromWrapper) MatchConn(conn libplugin.ConnMetadata) (skel.SkelPipeTo, error) {
	user := conn.User()

	matched := s.from.Username == user
	targetuser := s.to.Username

	if targetuser == "" {
		targetuser = user
	}

	if s.from.UsernameRegexMatch {
		re, err := regexp.Compile(s.from.Username)
		if err != nil {
			return nil, err
		}

		matched = re.MatchString(user)

		if matched {
			targetuser = re.ReplaceAllString(user, s.to.Username)
		}
	}

	if matched {
		toWrapper := skelpipeToWrapper{
			plugin:   s.plugin,
			pipe:     s.pipe,
			username: targetuser,
			to:       s.to,
		}

		if isKubectlExecEnabled(s.pipe) {
			privateKey, host, err := s.plugin.registerKubectlExecPipe(s.pipe, s.to)
			if err != nil {
				return nil, err
			}
			toWrapper.privateKeyOverride = privateKey
			toWrapper.hostOverride = host
			toWrapper.skipKnownHosts = true
		}

		if s.to.PrivateKeySecret.Name != "" || toWrapper.privateKeyOverride != "" {
			return &skelpipeToPrivateKeyWrapper{
				skelpipeToWrapper: toWrapper,
			}, nil
		}

		return &skelpipeToPasswordWrapper{
			skelpipeToWrapper: toWrapper,
		}, nil
	}

	return nil, nil
}

func (s *skelpipePasswordWrapper) TestPassword(conn libplugin.ConnMetadata, password []byte) (bool, error) {
	pwds, err := loadStringAndFile(s.from.HtpasswdData, s.from.HtpasswdFile)
	if err != nil {
		return false, err
	}

	if len(pwds) == 0 {
		return s.canPassThroughPassword(), nil
	}

	pwdmatched := false
	for _, data := range pwds {
		slog.Debug("try to match password using htpasswd")
		auth, err := htpasswd.NewFromReader(bytes.NewReader(data), htpasswd.DefaultSystems, nil)
		if err != nil {
			return false, err
		}

		if auth.Match(conn.User(), string(password)) {
			pwdmatched = true
		}
	}

	return pwdmatched, nil
}

func (s *skelpipePublicKeyWrapper) AuthorizedKeys(conn libplugin.ConnMetadata) ([]byte, error) {
	byteSlices, err := loadStringAndFile(s.from.AuthorizedKeysData, s.from.AuthorizedKeysFile)
	if err != nil {
		return nil, err
	}

	if s.from.AuthorizedKeysSecret.Name != "" {
		slog.Debug("mapping authorized keys from secret", "host", s.pipe.Spec.To.Host, "secret", s.from.AuthorizedKeysSecret.Name)
		anno := s.pipe.GetAnnotations()

		secret, err := s.plugin.k8sclient.Secrets(s.pipe.Namespace).Get(context.Background(), s.from.AuthorizedKeysSecret.Name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}

		for _, k := range []string{anno["sshpiper.com/authorizedkeys_field_name"], anno["authorizedkeys_field_name"], "authorized_keys", "authorizedkeys", "ssh-authorizedkeys"} {
			data := secret.Data[k]
			if data != nil {
				slog.Debug("found authorized keys in secret", "secret", s.from.AuthorizedKeysSecret.Name, "key", k)
				byteSlices = append(byteSlices, data)
				break
			}
		}

	}

	return bytes.Join(byteSlices, []byte("\n")), nil
}

func (s *skelpipePublicKeyWrapper) TrustedUserCAKeys(conn libplugin.ConnMetadata) ([]byte, error) {
	return nil, nil // TODO support trusted_user_ca_keys
}

func (s *skelpipeToPrivateKeyWrapper) PrivateKey(conn libplugin.ConnMetadata) ([]byte, []byte, error) {
	if s.privateKeyOverride != "" {
		privateKey, err := base64.StdEncoding.DecodeString(s.privateKeyOverride)
		if err != nil {
			return nil, nil, err
		}
		return privateKey, nil, nil
	}

	slog.Debug("mapping private key from secret", "host", s.to.Host, "secret", s.to.PrivateKeySecret.Name)
	secret, err := s.plugin.k8sclient.Secrets(s.pipe.Namespace).Get(context.Background(), s.to.PrivateKeySecret.Name, metav1.GetOptions{})
	if err != nil {
		return nil, nil, err
	}

	anno := s.pipe.GetAnnotations()
	var publicKey []byte
	var privateKey []byte

	for _, k := range []string{anno["sshpiper.com/privatekey_field_name"], anno["privatekey_field_name"], "ssh-privatekey", "privatekey"} {
		data := secret.Data[k]
		if data != nil {
			slog.Debug("found private key in secret", "secret", s.to.PrivateKeySecret.Name, "key", k)
			privateKey = data
			break
		}
	}

	if anno["no_ca_publickey"] != "true" && anno["sshpiper.com/no_ca_publickey"] != "true" {
		for _, k := range []string{anno["sshpiper.com/publickey_field_name"], anno["publickey_field_name"], "ssh-publickey-cert", "publickey-cert", "ssh-publickey", "publickey"} {
			data := secret.Data[k]
			if data != nil {
				slog.Debug("found publickey cert in secret", "secret", s.to.PrivateKeySecret.Name, "key", k)
				publicKey = data
				break
			}
		}
	}

	return privateKey, publicKey, nil
}

func (s *skelpipeToPasswordWrapper) OverridePassword(conn libplugin.ConnMetadata) ([]byte, error) {
	if s.to.PasswordSecret.Name != "" {
		slog.Debug("mapping password from secret", "host", s.to.Host, "secret", s.to.PasswordSecret.Name)
		secret, err := s.plugin.k8sclient.Secrets(s.pipe.Namespace).Get(context.Background(), s.to.PasswordSecret.Name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}

		anno := s.pipe.GetAnnotations()
		for _, k := range []string{anno["password_field_name"], "password"} {
			data := secret.Data[k]
			if data != nil {
				slog.Debug("found password in secret", "secret", s.to.PasswordSecret.Name, "key", k)
				return data, nil
			}
		}

		slog.Warn("password field not found in secret", "secret", s.to.PasswordSecret.Name)
	}

	return nil, nil
}

func loadStringAndFile(base64orraw string, filepath string) ([][]byte, error) {
	all := make([][]byte, 0, 2)

	if base64orraw != "" {
		data, err := base64.StdEncoding.DecodeString(base64orraw)
		if err != nil {
			data = []byte(base64orraw)
		}

		all = append(all, data)
	}

	if filepath != "" {
		data, err := os.ReadFile(filepath)
		if err != nil {
			return nil, err
		}

		all = append(all, data)
	}

	return all, nil
}

func (p *plugin) listPipe(_ libplugin.ConnMetadata) ([]skel.SkelPipe, error) {
	kpipes, err := p.list()
	if err != nil {
		return nil, err
	}

	var pipes []skel.SkelPipe
	for _, pipe := range kpipes {
		wrapper := &skelpipeWrapper{
			plugin: p,
			pipe:   pipe,
		}
		pipes = append(pipes, wrapper)

	}

	return pipes, nil
}
