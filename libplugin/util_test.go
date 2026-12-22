package libplugin

import (
	"io"
	"net"
	"strconv"
	"testing"
)

func TestChainedConfigLogger(t *testing.T) {
	var called []string

	first := func(w io.Writer, level string, tty bool) {
		called = append(called, "first:"+level)
	}
	second := func(w io.Writer, level string, tty bool) {
		if !tty {
			t.Fatalf("expected tty=true")
		}
		called = append(called, "second")
	}

	chained := ChainedConfigLogger(first, nil, second)
	chained(io.Discard, "debug", true)

	if len(called) != 2 || called[0] != "first:debug" || called[1] != "second" {
		t.Fatalf("unexpected calls: %#v", called)
	}
}

func TestSplitHostPortForSSH(t *testing.T) {
	tests := []struct {
		addr     string
		wantHost string
		wantPort int
	}{
		{"example.com", "example.com", 22},
		{"example.com:2222", "example.com", 2222},
		{"10.0.0.1", "10.0.0.1", 22},
		{"[::1]:2222", "::1", 2222},
		// a bracketed IPv6 address without a port must come back without
		// brackets, like the form that carries a port does.
		{"[::1]", "::1", 22},
		{"[fe80::1]", "fe80::1", 22},
	}

	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			host, port, err := SplitHostPortForSSH(tt.addr)
			if err != nil {
				t.Fatalf("SplitHostPortForSSH(%q) error: %v", tt.addr, err)
			}
			if host != tt.wantHost || port != tt.wantPort {
				t.Fatalf("SplitHostPortForSSH(%q) = (%q, %d), want (%q, %d)", tt.addr, host, port, tt.wantHost, tt.wantPort)
			}

			// callers rebuild the address with net.JoinHostPort
			want := net.JoinHostPort(tt.wantHost, strconv.Itoa(tt.wantPort))
			if got := net.JoinHostPort(host, strconv.Itoa(port)); got != want {
				t.Fatalf("rebuilt address = %q, want %q", got, want)
			}
		})
	}
}

func TestSplitHostPortForSSHInvalid(t *testing.T) {
	for _, addr := range []string{"", ":22", "::1"} {
		if _, _, err := SplitHostPortForSSH(addr); err == nil {
			t.Errorf("SplitHostPortForSSH(%q) expected error", addr)
		}
	}
}
