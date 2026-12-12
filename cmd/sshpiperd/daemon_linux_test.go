package main

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

func TestGenerateSshKeyRetriesAfterWriteFailure(t *testing.T) {
	const childKey = "SSHPIPER_TEST_LIMITED_KEYFILE"
	if keyfile := os.Getenv(childKey); keyfile != "" {
		// Permit one byte, then return EFBIG instead of terminating the child.
		signal.Ignore(unix.SIGXFSZ)
		var limit unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &limit); err != nil {
			t.Fatal(err)
		}
		if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: 1, Max: limit.Max}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &limit); err != nil {
				t.Error(err)
			}
		})
		if err := generateSshKey(keyfile, ssh.KeyAlgoECDSA384, false); !errors.Is(err, unix.EFBIG) {
			t.Fatalf("generateSshKey: got %v, want EFBIG", err)
		}
		return
	}

	keyfile := filepath.Join(t.TempDir(), "host_key")
	cmd := exec.Command(os.Args[0], "-test.run=^TestGenerateSshKeyRetriesAfterWriteFailure$")
	cmd.Env = append(os.Environ(), childKey+"="+keyfile)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("limited child: %v\n%s", err, out)
	}
	if err := generateSshKey(keyfile, ssh.KeyAlgoECDSA384, false); err != nil {
		t.Fatalf("retry after failed write: %v", err)
	}
}
