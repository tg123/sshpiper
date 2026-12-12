package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"flag"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urfave/cli/v2"
	"golang.org/x/crypto/ssh"
)

// generateTestKey generates an ed25519 private key, writes it to dir/name, and returns the signer
func generateTestKey(t *testing.T, dir, name string) ssh.Signer {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ed25519 key: %v", err)
	}
	_ = pub

	pemBlock, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("failed to marshal private key: %v", err)
	}

	keyPath := filepath.Join(dir, name)
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(pemBlock), 0o600); err != nil {
		t.Fatalf("failed to write key file: %v", err)
	}

	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("failed to create signer: %v", err)
	}

	return signer
}

// generateTestCert creates a self-signed ssh certificate for the given signer, writes it to dir/name
func generateTestCert(t *testing.T, signer ssh.Signer, dir, name string) string {
	t.Helper()

	cert := &ssh.Certificate{
		CertType:        ssh.HostCert,
		Key:             signer.PublicKey(),
		KeyId:           "test-host-cert",
		ValidPrincipals: []string{"localhost"},
		ValidBefore:     ssh.CertTimeInfinity,
	}

	// self-sign with the same key for testing
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatalf("failed to sign certificate: %v", err)
	}

	certPath := filepath.Join(dir, name)
	certBytes := ssh.MarshalAuthorizedKey(cert)
	if err := os.WriteFile(certPath, certBytes, 0o644); err != nil {
		t.Fatalf("failed to write cert file: %v", err)
	}

	return certPath
}

func generateTestUserCert(t *testing.T, signer ssh.Signer, dir, name string) string {
	t.Helper()

	cert := &ssh.Certificate{
		CertType:        ssh.UserCert,
		Key:             signer.PublicKey(),
		KeyId:           "test-user-cert",
		ValidPrincipals: []string{"testuser"},
		ValidBefore:     ssh.CertTimeInfinity,
	}

	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatalf("failed to sign user certificate: %v", err)
	}

	certPath := filepath.Join(dir, name)
	certBytes := ssh.MarshalAuthorizedKey(cert)
	if err := os.WriteFile(certPath, certBytes, 0o644); err != nil {
		t.Fatalf("failed to write user cert file: %v", err)
	}

	return certPath
}

func TestLoadCertSigner(t *testing.T) {
	dir := t.TempDir()
	signer := generateTestKey(t, dir, "host_key")
	certPath := generateTestCert(t, signer, dir, "host_key-cert.pub")

	t.Run("valid cert", func(t *testing.T) {
		certSigner, err := loadCertSigner(signer, certPath)
		if err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
		if certSigner == nil {
			t.Fatal("expected a non-nil cert signer")
		}
		// cert signer's public key should be a certificate
		if certSigner.PublicKey().Type() != "ssh-ed25519-cert-v01@openssh.com" {
			t.Errorf("expected cert key type, got %v", certSigner.PublicKey().Type())
		}
	})

	t.Run("missing file", func(t *testing.T) {
		_, err := loadCertSigner(signer, filepath.Join(dir, "nonexistent"))
		if err == nil {
			t.Fatal("expected error for missing file, got nil")
		}
	})

	t.Run("invalid cert content", func(t *testing.T) {
		badPath := filepath.Join(dir, "bad-cert.pub")
		if err := os.WriteFile(badPath, []byte("not a certificate"), 0o644); err != nil {
			t.Fatalf("failed to write bad cert: %v", err)
		}
		_, err := loadCertSigner(signer, badPath)
		if err == nil {
			t.Fatal("expected error for invalid cert, got nil")
		}
	})

	t.Run("valid key but not a certificate", func(t *testing.T) {
		// write a plain public key (not a cert) in authorized_key format
		pubPath := filepath.Join(dir, "plain.pub")
		pubBytes := ssh.MarshalAuthorizedKey(signer.PublicKey())
		if err := os.WriteFile(pubPath, pubBytes, 0o644); err != nil {
			t.Fatalf("failed to write pub key: %v", err)
		}
		_, err := loadCertSigner(signer, pubPath)
		if err == nil {
			t.Fatal("expected error for non-cert public key, got nil")
		}
	})

	t.Run("rejects user certificate", func(t *testing.T) {
		// a user cert has the right fingerprint but wrong cert type
		userCertPath := generateTestUserCert(t, signer, dir, "user-cert.pub")
		_, err := loadCertSigner(signer, userCertPath)
		if err == nil {
			t.Fatal("expected error for user certificate, got nil")
		}
	})
}

func TestCertSignerFromBytes(t *testing.T) {
	dir := t.TempDir()
	signer := generateTestKey(t, dir, "host_key")
	certPath := generateTestCert(t, signer, dir, "host_key-cert.pub")

	t.Run("valid host cert bytes", func(t *testing.T) {
		certBytes := mustReadFile(t, certPath)
		cs, err := certSignerFromBytes(signer, certBytes, "test")
		if err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
		if !strings.Contains(cs.PublicKey().Type(), "cert") {
			t.Errorf("expected cert key type, got %v", cs.PublicKey().Type())
		}
	})

	t.Run("rejects user cert bytes", func(t *testing.T) {
		userCertPath := generateTestUserCert(t, signer, dir, "user-cert.pub")
		certBytes := mustReadFile(t, userCertPath)
		_, err := certSignerFromBytes(signer, certBytes, "test")
		if err == nil {
			t.Fatal("expected error for user cert, got nil")
		}
		if !strings.Contains(err.Error(), "not a host certificate") {
			t.Errorf("expected 'not a host certificate' in error, got: %v", err)
		}
	})

	t.Run("rejects garbage bytes", func(t *testing.T) {
		_, err := certSignerFromBytes(signer, []byte("not a cert"), "test")
		if err == nil {
			t.Fatal("expected error for garbage bytes, got nil")
		}
	})

	t.Run("rejects mismatched key", func(t *testing.T) {
		// cert is for signer, but we pass a different key
		otherSigner := generateTestKey(t, dir, "other_key")
		certBytes := mustReadFile(t, certPath)
		_, err := certSignerFromBytes(otherSigner, certBytes, "test")
		if err == nil {
			t.Fatal("expected error for mismatched key, got nil")
		}
	})
}

func TestFindMatchingCert(t *testing.T) {
	dir := t.TempDir()

	// generate two keys and a cert for the first key only
	signer1 := generateTestKey(t, dir, "key1")
	signer2 := generateTestKey(t, dir, "key2")
	cert1Path := generateTestCert(t, signer1, dir, "cert1.pub")

	t.Run("matches correct cert", func(t *testing.T) {
		result := findMatchingCert(signer1, []string{cert1Path})
		if result != cert1Path {
			t.Errorf("expected %v, got %v", cert1Path, result)
		}
	})

	t.Run("no match for different key", func(t *testing.T) {
		result := findMatchingCert(signer2, []string{cert1Path})
		if result != "" {
			t.Errorf("expected empty string, got %v", result)
		}
	})

	t.Run("picks correct cert from multiple", func(t *testing.T) {
		cert2Path := generateTestCert(t, signer2, dir, "cert2.pub")
		result := findMatchingCert(signer2, []string{cert1Path, cert2Path})
		if result != cert2Path {
			t.Errorf("expected %v, got %v", cert2Path, result)
		}
	})

	t.Run("empty cert list", func(t *testing.T) {
		result := findMatchingCert(signer1, []string{})
		if result != "" {
			t.Errorf("expected empty string, got %v", result)
		}
	})

	t.Run("skips unreadable files", func(t *testing.T) {
		result := findMatchingCert(signer1, []string{
			filepath.Join(dir, "nonexistent"),
			cert1Path,
		})
		if result != cert1Path {
			t.Errorf("expected %v, got %v", cert1Path, result)
		}
	})

	t.Run("skips plain public key files", func(t *testing.T) {
		// a valid authorized_key entry that is NOT a certificate
		plainPubPath := filepath.Join(dir, "plain.pub")
		pubBytes := ssh.MarshalAuthorizedKey(signer1.PublicKey())
		if err := os.WriteFile(plainPubPath, pubBytes, 0o644); err != nil {
			t.Fatalf("failed to write plain pub key: %v", err)
		}
		result := findMatchingCert(signer1, []string{plainPubPath, cert1Path})
		if result != cert1Path {
			t.Errorf("expected %v, got %v", cert1Path, result)
		}
	})

	t.Run("skips invalid cert files", func(t *testing.T) {
		badPath := filepath.Join(dir, "garbage.pub")
		if err := os.WriteFile(badPath, []byte("not a cert"), 0o644); err != nil {
			t.Fatalf("failed to write bad file: %v", err)
		}
		result := findMatchingCert(signer1, []string{badPath, cert1Path})
		if result != cert1Path {
			t.Errorf("expected %v, got %v", cert1Path, result)
		}
	})

	t.Run("skips user cert and picks host cert for same key", func(t *testing.T) {
		userCertPath := generateTestUserCert(t, signer1, dir, "user-cert-match.pub")
		result := findMatchingCert(signer1, []string{userCertPath, cert1Path})
		if result != cert1Path {
			t.Errorf("expected host cert %v, got %v", cert1Path, result)
		}
	})

	t.Run("returns empty when only user cert matches fingerprint", func(t *testing.T) {
		userCertPath := generateTestUserCert(t, signer1, dir, "only-user-cert.pub")
		result := findMatchingCert(signer1, []string{userCertPath})
		if result != "" {
			t.Errorf("expected empty string, got %v", result)
		}
	})
}

func newTestCLIContext(t *testing.T, flags map[string]string) *cli.Context {
	t.Helper()

	set := flag.NewFlagSet("test", flag.ContinueOnError)
	for k, v := range flags {
		set.String(k, v, "")
	}

	return cli.NewContext(&cli.App{}, set, nil)
}

func keyToBase64(t *testing.T, path string) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(mustReadFile(t, path))
}

func certToBase64(t *testing.T, path string) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(mustReadFile(t, path))
}

func TestLoadHostKeys(t *testing.T) {
	dir := t.TempDir()

	// generate a valid host key for the file-based path
	generateTestKey(t, dir, "host_key")
	keyPath := filepath.Join(dir, "host_key")

	// generate a second unrelated key + cert for mismatch tests
	otherSigner := generateTestKey(t, dir, "other_key")
	otherCertPath := generateTestCert(t, otherSigner, dir, "other_key-cert.pub")

	// generate a matching host cert for the primary key
	primarySigner, _ := ssh.ParsePrivateKey(mustReadFile(t, keyPath))
	matchingCertPath := generateTestCert(t, primarySigner, dir, "host_key-cert.pub")

	// generate a user cert for the primary key (wrong cert type)
	userCertPath := generateTestUserCert(t, primarySigner, dir, "host_key-user-cert.pub")

	t.Run("plain key without server-cert flag", func(t *testing.T) {
		ctx := newTestCLIContext(t, map[string]string{
			"server-key-data":          "",
			"server-cert":              "",
			"server-cert-data":         "",
			"server-key":               keyPath,
			"server-key-generate-mode": "disable",
		})

		signers, err := loadHostKeys(ctx)
		if err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
		if len(signers) == 0 {
			t.Fatal("expected at least one signer")
		}
		if strings.Contains(signers[0].PublicKey().Type(), "cert") {
			t.Errorf("expected plain key type, got %v", signers[0].PublicKey().Type())
		}
	})

	t.Run("errors when cert glob matches nothing", func(t *testing.T) {
		ctx := newTestCLIContext(t, map[string]string{
			"server-key-data":          "",
			"server-cert":              filepath.Join(dir, "*.nonexistent"),
			"server-cert-data":         "",
			"server-key":               keyPath,
			"server-key-generate-mode": "disable",
		})

		_, err := loadHostKeys(ctx)
		if err == nil {
			t.Fatal("expected error when cert glob matches nothing, got nil")
		}
		if !strings.Contains(err.Error(), "matched no files") {
			t.Errorf("expected 'matched no files' error, got: %v", err)
		}
	})

	t.Run("errors when cert glob pattern is malformed", func(t *testing.T) {
		ctx := newTestCLIContext(t, map[string]string{
			"server-key-data":          "",
			"server-cert":              "[invalid",
			"server-cert-data":         "",
			"server-key":               keyPath,
			"server-key-generate-mode": "disable",
		})

		_, err := loadHostKeys(ctx)
		if err == nil {
			t.Fatal("expected error for malformed glob, got nil")
		}
	})

	t.Run("errors when key-data is invalid base64", func(t *testing.T) {
		ctx := newTestCLIContext(t, map[string]string{
			"server-key-data":          "!!!not-valid-base64!!!",
			"server-cert":              "",
			"server-cert-data":         "",
			"server-key":               "",
			"server-key-generate-mode": "disable",
		})

		_, err := loadHostKeys(ctx)
		if err == nil {
			t.Fatal("expected error for invalid base64 key-data, got nil")
		}
	})

	t.Run("errors when key-data decodes to invalid key", func(t *testing.T) {
		// valid base64 but not a valid ssh private key
		ctx := newTestCLIContext(t, map[string]string{
			"server-key-data":          base64.StdEncoding.EncodeToString([]byte("not an ssh key")),
			"server-cert":              "",
			"server-cert-data":         "",
			"server-key":               "",
			"server-key-generate-mode": "disable",
		})

		_, err := loadHostKeys(ctx)
		if err == nil {
			t.Fatal("expected error for garbage key-data, got nil")
		}
	})

	t.Run("errors when server-key file is unreadable", func(t *testing.T) {
		// file must exist (so glob matches it) but be unreadable
		unreadablePath := filepath.Join(dir, "unreadable_key")
		if err := os.WriteFile(unreadablePath, []byte("data"), 0o000); err != nil {
			t.Fatalf("failed to write unreadable key file: %v", err)
		}

		ctx := newTestCLIContext(t, map[string]string{
			"server-key-data":          "",
			"server-cert":              "",
			"server-cert-data":         "",
			"server-key":               unreadablePath,
			"server-key-generate-mode": "disable",
		})

		_, err := loadHostKeys(ctx)
		if err == nil {
			t.Fatal("expected error for unreadable key file, got nil")
		}
		if !strings.Contains(err.Error(), "failed to read server key") {
			t.Errorf("expected 'failed to read server key' in error, got: %v", err)
		}
	})

	t.Run("errors when server-key file contains invalid key", func(t *testing.T) {
		// write a file that exists but is not a valid private key
		badKeyPath := filepath.Join(dir, "bad_key")
		if err := os.WriteFile(badKeyPath, []byte("not a private key"), 0o600); err != nil {
			t.Fatalf("failed to write bad key file: %v", err)
		}

		ctx := newTestCLIContext(t, map[string]string{
			"server-key-data":          "",
			"server-cert":              "",
			"server-cert-data":         "",
			"server-key":               badKeyPath,
			"server-key-generate-mode": "disable",
		})

		_, err := loadHostKeys(ctx)
		if err == nil {
			t.Fatal("expected error for invalid key file, got nil")
		}
		if !strings.Contains(err.Error(), "failed to parse server key") {
			t.Errorf("expected 'failed to parse server key' in error, got: %v", err)
		}
	})

	t.Run("generated key with cert flag errors on mismatch", func(t *testing.T) {
		// cert was created for primarySigner, but generate-mode=always
		// creates a brand new key that won't match
		genKeyPath := filepath.Join(dir, "generated_key")
		ctx := newTestCLIContext(t, map[string]string{
			"server-key-data":          "",
			"server-cert":              matchingCertPath,
			"server-cert-data":         "",
			"server-key":               genKeyPath,
			"server-key-generate-mode": "always",
		})

		t.Run("certificate alone reuses its legacy Ed25519 key in always mode", func(t *testing.T) {
			dir := t.TempDir()
			pinned := generateTestKey(t, dir, ed25519HostKeyFile)
			ctx := newTestCLIContext(t, map[string]string{
				"server-key-dir":           dir,
				"server-cert":              generateTestCert(t, pinned, dir, "host-cert.pub"),
				"server-key-generate-mode": "always",
			})
			signers, err := loadHostKeys(ctx)
			if err != nil || len(signers) != 1 || signers[0].PublicKey().Type() != ssh.CertAlgoED25519v01 {
				t.Fatalf("expected the original certified identity: %v, %v", signers, err)
			}
		})

		_, err := loadHostKeys(ctx)
		if err == nil {
			t.Fatal("expected error when cert doesn't match generated key, got nil")
		}
		if !strings.Contains(err.Error(), "no host certificate") {
			t.Errorf("expected 'no host certificate' in error, got: %v", err)
		}
	})

	t.Run("file key errors when no cert matches fingerprint", func(t *testing.T) {
		ctx := newTestCLIContext(t, map[string]string{
			"server-key-data":          "",
			"server-cert":              otherCertPath,
			"server-cert-data":         "",
			"server-key":               keyPath,
			"server-key-generate-mode": "disable",
		})

		_, err := loadHostKeys(ctx)
		if err == nil {
			t.Fatal("expected error when no cert matches key, got nil")
		}
		if !strings.Contains(err.Error(), "no host certificate") {
			t.Errorf("expected 'no host certificate' in error, got: %v", err)
		}
	})

	t.Run("file key skips user cert and errors on no host cert match", func(t *testing.T) {
		// user cert has the right fingerprint but is filtered out by
		// findMatchingCert, so the error is "no host certificate"
		ctx := newTestCLIContext(t, map[string]string{
			"server-key-data":          "",
			"server-cert":              userCertPath,
			"server-cert-data":         "",
			"server-key":               keyPath,
			"server-key-generate-mode": "disable",
		})

		_, err := loadHostKeys(ctx)
		if err == nil {
			t.Fatal("expected error when only user cert available, got nil")
		}
		if !strings.Contains(err.Error(), "no host certificate") {
			t.Errorf("expected 'no host certificate' in error, got: %v", err)
		}
	})

	t.Run("file key loads cert successfully", func(t *testing.T) {
		ctx := newTestCLIContext(t, map[string]string{
			"server-key-data":          "",
			"server-cert":              matchingCertPath,
			"server-cert-data":         "",
			"server-key":               keyPath,
			"server-key-generate-mode": "disable",
		})

		signers, err := loadHostKeys(ctx)
		if err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
		if len(signers) == 0 {
			t.Fatal("expected at least one signer")
		}
		if !strings.Contains(signers[0].PublicKey().Type(), "cert") {
			t.Errorf("expected cert key type, got %v", signers[0].PublicKey().Type())
		}
	})

	t.Run("base64 key errors when no cert matches fingerprint", func(t *testing.T) {
		ctx := newTestCLIContext(t, map[string]string{
			"server-key-data":          keyToBase64(t, keyPath),
			"server-cert":              otherCertPath,
			"server-cert-data":         "",
			"server-key":               "",
			"server-key-generate-mode": "disable",
		})

		_, err := loadHostKeys(ctx)
		if err == nil {
			t.Fatal("expected error when no cert matches base64 key, got nil")
		}
		if !strings.Contains(err.Error(), "no host certificate") {
			t.Errorf("expected 'no host certificate' in error, got: %v", err)
		}
	})

	t.Run("base64 key skips user cert and errors on no host cert match", func(t *testing.T) {
		// user cert has the right fingerprint but is filtered out by
		// findMatchingCert, so the error is "no host certificate"
		ctx := newTestCLIContext(t, map[string]string{
			"server-key-data":          keyToBase64(t, keyPath),
			"server-cert":              userCertPath,
			"server-cert-data":         "",
			"server-key":               "",
			"server-key-generate-mode": "disable",
		})

		_, err := loadHostKeys(ctx)
		if err == nil {
			t.Fatal("expected error when only user cert available, got nil")
		}
		if !strings.Contains(err.Error(), "no host certificate") {
			t.Errorf("expected 'no host certificate' in error, got: %v", err)
		}
	})

	t.Run("base64 key loads cert successfully", func(t *testing.T) {
		ctx := newTestCLIContext(t, map[string]string{
			"server-key-data":          keyToBase64(t, keyPath),
			"server-cert":              matchingCertPath,
			"server-cert-data":         "",
			"server-key":               "",
			"server-key-generate-mode": "disable",
		})

		signers, err := loadHostKeys(ctx)
		if err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
		if len(signers) == 0 {
			t.Fatal("expected at least one signer")
		}
		if !strings.Contains(signers[0].PublicKey().Type(), "cert") {
			t.Errorf("expected cert key type, got %v", signers[0].PublicKey().Type())
		}
	})

	t.Run("base64 key + cert-data loads cert successfully", func(t *testing.T) {
		ctx := newTestCLIContext(t, map[string]string{
			"server-key-data":          keyToBase64(t, keyPath),
			"server-cert":              "",
			"server-cert-data":         certToBase64(t, matchingCertPath),
			"server-key":               "",
			"server-key-generate-mode": "disable",
		})

		signers, err := loadHostKeys(ctx)
		if err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
		if len(signers) == 0 {
			t.Fatal("expected at least one signer")
		}
		if !strings.Contains(signers[0].PublicKey().Type(), "cert") {
			t.Errorf("expected cert key type, got %v", signers[0].PublicKey().Type())
		}
	})

	t.Run("base64 key + cert-data errors when key mismatch", func(t *testing.T) {
		ctx := newTestCLIContext(t, map[string]string{
			"server-key-data":          keyToBase64(t, keyPath),
			"server-cert":              "",
			"server-cert-data":         certToBase64(t, otherCertPath),
			"server-key":               "",
			"server-key-generate-mode": "disable",
		})

		_, err := loadHostKeys(ctx)
		if err == nil {
			t.Fatal("expected error for mismatched key + cert-data, got nil")
		}
		if !strings.Contains(err.Error(), "--server-cert-data") {
			t.Errorf("expected '--server-cert-data' in error, got: %v", err)
		}
	})

	t.Run("base64 key + cert-data errors for user cert", func(t *testing.T) {
		ctx := newTestCLIContext(t, map[string]string{
			"server-key-data":          keyToBase64(t, keyPath),
			"server-cert":              "",
			"server-cert-data":         certToBase64(t, userCertPath),
			"server-key":               "",
			"server-key-generate-mode": "disable",
		})

		_, err := loadHostKeys(ctx)
		if err == nil {
			t.Fatal("expected error for user cert via cert-data, got nil")
		}
		if !strings.Contains(err.Error(), "not a host certificate") {
			t.Errorf("expected 'not a host certificate' in error, got: %v", err)
		}
	})

	t.Run("cert-data errors for invalid base64", func(t *testing.T) {
		ctx := newTestCLIContext(t, map[string]string{
			"server-key-data":          keyToBase64(t, keyPath),
			"server-cert":              "",
			"server-cert-data":         "!!!not-valid-base64!!!",
			"server-key":               "",
			"server-key-generate-mode": "disable",
		})

		_, err := loadHostKeys(ctx)
		if err == nil {
			t.Fatal("expected error for invalid base64 cert-data, got nil")
		}
		if !strings.Contains(err.Error(), "decode") {
			t.Errorf("expected decode error, got: %v", err)
		}
	})

	t.Run("file key + cert-data loads cert successfully", func(t *testing.T) {
		ctx := newTestCLIContext(t, map[string]string{
			"server-key-data":          "",
			"server-cert":              "",
			"server-cert-data":         certToBase64(t, matchingCertPath),
			"server-key":               keyPath,
			"server-key-generate-mode": "disable",
		})

		signers, err := loadHostKeys(ctx)
		if err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
		if len(signers) == 0 {
			t.Fatal("expected at least one signer")
		}
		if !strings.Contains(signers[0].PublicKey().Type(), "cert") {
			t.Errorf("expected cert key type, got %v", signers[0].PublicKey().Type())
		}
	})

	t.Run("file key + cert-data errors when key mismatch", func(t *testing.T) {
		ctx := newTestCLIContext(t, map[string]string{
			"server-key-data":          "",
			"server-cert":              "",
			"server-cert-data":         certToBase64(t, otherCertPath),
			"server-key":               keyPath,
			"server-key-generate-mode": "disable",
		})

		_, err := loadHostKeys(ctx)
		if err == nil {
			t.Fatal("expected error for mismatched file key + cert-data, got nil")
		}
		if !strings.Contains(err.Error(), "--server-cert-data") {
			t.Errorf("expected '--server-cert-data' in error, got: %v", err)
		}
	})

	t.Run("cert-data takes priority over cert file", func(t *testing.T) {
		// --server-cert points to other key's cert (would fail),
		// but --server-cert-data has the matching cert (should succeed)
		ctx := newTestCLIContext(t, map[string]string{
			"server-key-data":          keyToBase64(t, keyPath),
			"server-cert":              otherCertPath,
			"server-cert-data":         certToBase64(t, matchingCertPath),
			"server-key":               "",
			"server-key-generate-mode": "disable",
		})

		signers, err := loadHostKeys(ctx)
		if err != nil {
			t.Fatalf("expected cert-data to take priority, got error: %v", err)
		}
		if len(signers) == 0 {
			t.Fatal("expected at least one signer")
		}
		if !strings.Contains(signers[0].PublicKey().Type(), "cert") {
			t.Errorf("expected cert key type, got %v", signers[0].PublicKey().Type())
		}
	})

	t.Run("cert-data errors when multiple file keys match wildcard", func(t *testing.T) {
		multiDir := t.TempDir()
		generateTestKey(t, multiDir, "key_a")
		generateTestKey(t, multiDir, "key_b")

		ctx := newTestCLIContext(t, map[string]string{
			"server-key-data":          "",
			"server-cert":              "",
			"server-cert-data":         certToBase64(t, matchingCertPath),
			"server-key":               filepath.Join(multiDir, "key_*"),
			"server-key-generate-mode": "disable",
		})

		_, err := loadHostKeys(ctx)
		if err == nil {
			t.Fatal("expected error for cert-data with multiple keys, got nil")
		}
		if !strings.Contains(err.Error(), "single certificate") {
			t.Errorf("expected 'single certificate' in error, got: %v", err)
		}
		if !strings.Contains(err.Error(), "--server-cert") {
			t.Errorf("expected guidance to use --server-cert, got: %v", err)
		}
	})
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read %v: %v", path, err)
	}

	return data
}

func TestLoadHostKeysGenerateType(t *testing.T) {
	for _, tc := range []struct {
		keyType  string
		wantType string
	}{
		{"", ssh.KeyAlgoECDSA384},
		{"ecdsa", ssh.KeyAlgoECDSA384},
		{ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA384},
		{ssh.KeyAlgoMLDSA44Ed25519, ssh.KeyAlgoMLDSA44Ed25519},
	} {
		t.Run(tc.keyType, func(t *testing.T) {
			keyPath := filepath.Join(t.TempDir(), "generated_key")
			ctx := newTestCLIContext(t, map[string]string{
				"server-key-data":          "",
				"server-cert":              "",
				"server-cert-data":         "",
				"server-key":               keyPath,
				"server-key-generate-mode": "notexist",
				"server-key-generate-type": tc.keyType,
			})

			signers, err := loadHostKeys(ctx)
			if err != nil {
				t.Fatalf("loadHostKeys: %v", err)
			}
			if len(signers) != 1 || signers[0].PublicKey().Type() != tc.wantType {
				t.Fatalf("generated signers %v, want one %s key", signers, tc.wantType)
			}

			// The generated file must load again, e.g. after a restart.
			if _, err := ssh.ParsePrivateKey(mustReadFile(t, keyPath)); err != nil {
				t.Fatalf("reparse generated key: %v", err)
			}
		})
	}

	for _, invalid := range []string{"dsa", "ed25519", "ecdsa,ed25519"} {
		dir := t.TempDir()
		ctx := newTestCLIContext(t, map[string]string{
			"server-key-dir":           dir,
			"server-key-generate-mode": "always",
			"server-key-generate-type": invalid,
		})
		if _, err := loadHostKeys(ctx); err == nil || !strings.Contains(err.Error(), "unknown server-key-generate-type") {
			t.Fatalf("expected unknown type error for %q, got %v", invalid, err)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatalf("invalid type %q must not create any keys: %v, %v", invalid, entries, err)
		}
	}
}

func TestGenerateHostKeyTypeList(t *testing.T) {
	dir := t.TempDir()
	flags := map[string]string{
		"server-key-dir":           dir,
		"server-key-generate-type": "ecdsa, " + ssh.KeyAlgoMLDSA44Ed25519,
	}
	signers, err := loadHostKeys(newTestCLIContext(t, flags))
	if err != nil {
		t.Fatal(err)
	}
	if len(signers) != 2 || signers[0].PublicKey().Type() != ssh.KeyAlgoMLDSA44Ed25519 || signers[1].PublicKey().Type() != ssh.KeyAlgoECDSA384 {
		t.Fatalf("unexpected generated host keys: %v", signers)
	}

	flags["server-key"] = filepath.Join(dir, "explicit_key")
	flags["server-key-generate-mode"] = "notexist"
	if _, err := loadHostKeys(newTestCLIContext(t, flags)); err == nil || !strings.Contains(err.Error(), "multiple --server-key-generate-type") {
		t.Fatalf("expected a configuration error for two types at one path, got %v", err)
	}
	if _, err := os.Stat(flags["server-key"]); !os.IsNotExist(err) {
		t.Fatalf("explicit file should not have been created, got %v", err)
	}
}

func TestDefaultHostKeys(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ssh")
	ctx := newTestCLIContext(t, map[string]string{"server-key-dir": dir})
	load := func(ctx *cli.Context) map[string]string {
		t.Helper()
		signers, err := loadHostKeys(ctx)
		if err != nil {
			t.Fatal(err)
		}
		keys := map[string]string{}
		for _, signer := range signers {
			key := signer.PublicKey()
			keys[key.Type()] = ssh.FingerprintSHA256(key)
		}
		return keys
	}

	first := load(ctx)
	if len(first) != 2 || first[ssh.KeyAlgoECDSA384] == "" || first[ssh.KeyAlgoMLDSA44Ed25519] == "" {
		t.Fatalf("unexpected default host keys: %v", first)
	}
	if _, err := os.Stat(filepath.Join(dir, "ssh_host_ed25519_key")); !os.IsNotExist(err) {
		t.Fatalf("unexpected Ed25519 key on a fresh install: %v", err)
	}
	if restart := load(ctx); !maps.Equal(first, restart) {
		t.Fatalf("restart changed host keys: %v -> %v", first, restart)
	}

	legacyDir := t.TempDir()
	legacy := generateTestKey(t, legacyDir, "ssh_host_ed25519_key")
	legacyPath := filepath.Join(legacyDir, "ssh_host_ed25519_key")
	original := mustReadFile(t, legacyPath)
	readOnly := newTestCLIContext(t, map[string]string{"server-key-dir": legacyDir, "server-key-generate-mode": "disable"})
	if _, err := loadHostKeys(readOnly); err == nil || !strings.Contains(err.Error(), "no server key found") {
		t.Fatalf("expected no default key in an Ed25519-only directory, got %v", err)
	}
	upgraded := load(newTestCLIContext(t, map[string]string{"server-key-dir": legacyDir}))
	if len(upgraded) != 2 || upgraded[ssh.KeyAlgoECDSA384] == "" || upgraded[ssh.KeyAlgoMLDSA44Ed25519] == "" {
		t.Fatalf("unexpected host keys after upgrade: %v", upgraded)
	}
	if !bytes.Equal(mustReadFile(t, legacyPath), original) {
		t.Fatal("upgrade modified the existing Ed25519 key file")
	}
	always := func(dir string) map[string]string {
		return load(newTestCLIContext(t, map[string]string{"server-key-dir": dir, "server-key-generate-mode": "always"}))
	}
	freshDir := t.TempDir()
	always(freshDir)
	if _, err := os.Stat(filepath.Join(freshDir, "ssh_host_ed25519_key")); !os.IsNotExist(err) {
		t.Fatalf("always: unexpected Ed25519 key on a fresh install: %v", err)
	}
	rotated := always(legacyDir)
	if len(rotated) != len(upgraded) {
		t.Fatalf("always: unexpected host keys after rotation: %v", rotated)
	}
	for algo, before := range upgraded {
		if after := rotated[algo]; after == "" || after == before {
			t.Errorf("always: expected %s to rotate: %q -> %q", algo, before, after)
		}
	}
	if !bytes.Equal(mustReadFile(t, legacyPath), original) {
		t.Fatal("always: modified the existing Ed25519 key file")
	}
	explicit := load(newTestCLIContext(t, map[string]string{"server-key": legacyPath}))
	if len(explicit) != 1 || explicit[ssh.KeyAlgoED25519] != ssh.FingerprintSHA256(legacy.PublicKey()) {
		t.Fatalf("explicit Ed25519 key did not retain its fingerprint: %v", explicit)
	}
}

func TestDefaultHostKeyAllowlist(t *testing.T) {
	dir := t.TempDir()
	load := func(list, key, mode string) ([]ssh.Signer, error) {
		t.Helper()
		set := flag.NewFlagSet("test", flag.ContinueOnError)
		set.String("server-key-dir", dir, "")
		set.String("server-key", key, "")
		set.String("server-key-generate-mode", mode, "")
		set.Var(cli.NewStringSlice(), "default-host-key-algos", "")
		if err := set.Parse([]string{"--default-host-key-algos=" + list}); err != nil {
			t.Fatal(err)
		}
		return loadHostKeys(cli.NewContext(&cli.App{}, set, nil))
	}

	// A restricted first start still provisions both identities.
	signers, err := load(ssh.KeyAlgoMLDSA44Ed25519, "", "")
	if err != nil || len(signers) != 1 || signers[0].PublicKey().Type() != ssh.KeyAlgoMLDSA44Ed25519 {
		t.Fatalf("hybrid-only policy: %v, %v", signers, err)
	}
	classicalKey := filepath.Join(dir, "ssh_host_ecdsa_p384_key")
	classicalSigner, err := ssh.ParsePrivateKey(mustReadFile(t, classicalKey))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ list, key string }{
		{ssh.KeyAlgoECDSA384, ""},
		{ssh.KeyAlgoMLDSA44Ed25519, classicalKey}, // explicit key overrides default policy
	} {
		signers, err = load(tc.list, tc.key, "")
		if err != nil || len(signers) != 1 || ssh.FingerprintSHA256(signers[0].PublicKey()) != ssh.FingerprintSHA256(classicalSigner.PublicKey()) {
			t.Fatalf("list %q, key %q: %v, %v", tc.list, tc.key, signers, err)
		}
	}
	if signers, err := load(ssh.KeyAlgoECDSA384+","+ssh.KeyAlgoMLDSA44Ed25519, "", ""); err != nil || len(signers) != 2 {
		t.Fatalf("comma-separated policy: %v, %v", signers, err)
	}
	if _, err := load(ssh.KeyAlgoED25519, "", "always"); err == nil || !strings.Contains(err.Error(), "no available host key") {
		t.Fatalf("expected no available Ed25519 key, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ed25519HostKeyFile)); !os.IsNotExist(err) {
		t.Fatalf("Ed25519-only policy created a key: %v", err)
	}
	pinned := generateTestKey(t, dir, ed25519HostKeyFile)
	if signers, err := load(ssh.KeyAlgoED25519, "", "always"); err != nil || len(signers) != 1 || ssh.FingerprintSHA256(signers[0].PublicKey()) != ssh.FingerprintSHA256(pinned.PublicKey()) {
		t.Fatalf("Ed25519-only policy did not reuse the existing key: %v, %v", signers, err)
	}
	for _, invalid := range []string{"", ssh.KeyAlgoED25519 + ",typo"} {
		if _, err := load(invalid, "", ""); err == nil {
			t.Errorf("accepted invalid default-host-key-algos %q", invalid)
		}
	}
}
