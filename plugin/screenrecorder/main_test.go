package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/tg123/sshpiper/libplugin"
	"golang.org/x/crypto/ssh"
)

type batches struct {
	libplugin.PacketStream
	input []*libplugin.PacketBatch
}

func (s *batches) Recv() (*libplugin.PacketBatch, error) {
	if len(s.input) == 0 {
		return nil, io.EOF
	}
	b := s.input[0]
	s.input = s.input[1:]
	return b, nil
}

func TestInterleavedChannelsAndReuse(t *testing.T) {
	// The SFTP and shell channels use different IDs on each end. After both
	// closes the shell's IDs are reused for a second, distinct recording.
	open := func(id uint32) []byte {
		return ssh.Marshal(struct {
			Type            byte
			Kind            string
			ID, Window, Max uint32
		}{90, "session", id, 65536, 32768})
	}
	confirm := func(client, server uint32) []byte {
		return ssh.Marshal(struct {
			Type                        byte
			Client, Server, Window, Max uint32
		}{91, client, server, 65536, 32768})
	}
	req := func(id uint32, kind string) []byte {
		return ssh.Marshal(struct {
			Type  byte
			ID    uint32
			Kind  string
			Reply bool
		}{98, id, kind, false})
	}
	data := func(id uint32, text string) []byte {
		return ssh.Marshal(struct {
			Type byte
			ID   uint32
			Text string
		}{94, id, text})
	}
	closeChan := func(id uint32) []byte {
		return ssh.Marshal(struct {
			Type byte
			ID   uint32
		}{97, id})
	}
	const up, down = libplugin.PacketDirection_TO_UPSTREAM, libplugin.PacketDirection_TO_DOWNSTREAM
	for _, format := range []string{"asciicast", "typescript"} {
		t.Run(format, func(t *testing.T) {
			path := t.TempDir()
			root, err := os.OpenRoot(path)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			b := &libplugin.PacketBatch{PipeId: "pipe", UserName: "user", Finished: true}
			for i, p := range []struct {
				d libplugin.PacketDirection
				b []byte
			}{
				{up, open(1)},
				{up, open(2)},
				{down, confirm(2, 7)},
				{down, confirm(1, 8)},
				{up, append(req(7, "subsystem"), ssh.Marshal(struct{ Kind string }{"sftp"})...)},
				{up, req(8, "shell")},
				{down, data(2, "file contents")},
				{down, data(1, "first terminal")},
				{up, closeChan(8)},
				{down, closeChan(1)},
				{up, open(1)},
				{down, confirm(1, 8)},
				{up, req(8, "shell")},
				{down, data(1, "second terminal")},
			} {
				b.Packets = append(b.Packets, &libplugin.PacketSample{PipeId: "pipe", Direction: p.d, Sequence: uint64(i + 1), UnixNanos: int64(i+1) * 1e9, Payload: p.b})
			}
			if err := (recorder{root, format, true}).observe(&batches{input: []*libplugin.PacketBatch{b}}); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(path, "user")
			if _, err := os.Stat(filepath.Join(dir, "pipe.incomplete")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("complete recording has marker: %v", err)
			}
			names, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			var content []byte
			for _, name := range names {
				v, err := os.ReadFile(filepath.Join(dir, name.Name()))
				if err != nil {
					t.Fatal(err)
				}
				content = append(content, v...)
			}
			if len(names) != 2 || !bytes.Contains(content, []byte("first terminal")) || !bytes.Contains(content, []byte("second terminal")) || bytes.Contains(content, []byte("file contents")) {
				t.Fatalf("wrong %s recording: %s", format, content)
			}
		})
	}
}

func TestIncompleteRecordingMarker(t *testing.T) {
	for _, finished := range []bool{false, true} {
		path := t.TempDir()
		root, err := os.OpenRoot(path)
		if err != nil {
			t.Fatal(err)
		}
		r := recorder{root, "asciicast", false}
		err = r.observe(&batches{input: []*libplugin.PacketBatch{{PipeId: "p", UserName: "user", LostBefore: 1, Finished: finished}}})
		if !finished && !errors.Is(err, io.ErrUnexpectedEOF) || finished && err != nil {
			t.Fatalf("finished=%v: %v", finished, err)
		}
		if _, err := root.Stat("p/p.incomplete"); err != nil {
			t.Fatal(err)
		}
		root.Close()
	}
}
