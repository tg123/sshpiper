package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tg123/sshpiper/libplugin"
	"github.com/tg123/sshpiper/libplugin/packet"
	"github.com/urfave/cli/v2"
	"golang.org/x/crypto/ssh"
)

func main() {
	libplugin.CreateAndRunPluginTemplate(&libplugin.PluginTemplate{
		Name: "screenrecorder", Usage: "Record established SSH session output",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "dir", Required: true}, &cli.StringFlag{Name: "format", Value: "asciicast"},
			&cli.BoolFlag{Name: "username-as-recorddir"},
		},
		CreateConfig: func(c *cli.Context) (*libplugin.SshPiperPluginConfig, error) {
			format := c.String("format")
			if format != "asciicast" && format != "typescript" {
				return nil, fmt.Errorf("unsupported recording format %q", format)
			}
			dir := c.String("dir")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, err
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				return nil, err
			}
			rec := recorder{root, format, c.Bool("username-as-recorddir")}
			return &libplugin.SshPiperPluginConfig{Peer: &libplugin.PeerConfig{ObservePackets: rec.observe}}, nil
		},
	})
}

type recorder struct {
	root   *os.Root
	format string
	byUser bool
}

type terminal struct {
	width, height uint32
	env           map[string]string
	start         int64
	cast          *os.File
}

type recording struct {
	dir         *os.Root
	id, format  string
	decoder     packet.Decoder
	channels    map[*packet.Channel]*terminal
	out, timing *os.File
	last        int64
}

func component(s string) bool {
	return s != "." && filepath.IsLocal(s) && !strings.ContainsAny(s, "/\\:\x00")
}

func (r recorder) observe(stream libplugin.PacketStream) (result error) {
	b, err := stream.Recv()
	if err != nil {
		return err
	}
	id, user := b.PipeId, b.UserName
	part := id
	if r.byUser {
		part = user
	}
	if !component(id) || !component(part) {
		return errors.New("invalid recording directory component")
	}
	if err := r.root.Mkdir(part, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	dir, err := r.root.OpenRoot(part)
	if err != nil {
		return err
	}
	defer dir.Close()
	s := &recording{dir: dir, id: id, format: r.format, channels: make(map[*packet.Channel]*terminal)}
	// Write ahead: a crash, truncated RPC or disk error must not leave a
	// recording looking complete. Only remove the marker after closing files.
	marker := id + ".incomplete"
	f, err := s.create(marker)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	var finished, loss bool
	defer func() {
		result = errors.Join(result, s.close())
		if result == nil && finished && !loss {
			result = dir.Remove(marker)
		}
	}()
	for {
		if b.PipeId != id || b.UserName != user {
			return errors.New("pipe identity changed in observation stream")
		}
		if b.LostBefore != 0 {
			loss = true
			if err := s.resetChannels(); err != nil {
				return err
			}
		}
		for _, p := range b.Packets {
			if p.PipeId != id {
				return errors.New("wrong pipe in packet batch")
			}
			if err := s.write(p); err != nil {
				return err
			}
		}
		if b.Finished {
			finished = true
			return nil
		}
		b, err = stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
	}
}

func (s *recording) create(name string) (*os.File, error) {
	return s.dir.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
}

func (s *recording) resetChannels() error {
	var err error
	for _, term := range s.channels {
		if term.cast != nil {
			err = errors.Join(err, term.cast.Close())
		}
	}
	clear(s.channels)
	s.decoder = packet.Decoder{}
	return err
}

func (s *recording) close() error {
	err := s.resetChannels()
	if s.out != nil {
		_, e := fmt.Fprintf(s.out, "Script done on %d\n", time.Now().Unix())
		err = errors.Join(err, e, s.out.Close())
	}
	if s.timing != nil {
		err = errors.Join(err, s.timing.Close())
	}
	return err
}

func (s *recording) write(p *libplugin.PacketSample) error {
	ev, err := s.decoder.Decode(p)
	if err != nil || ev == nil {
		return err
	}
	c := ev.Channel
	if ev.Type == 90 {
		if c.Kind != "session" {
			c.Ignore()
			return nil
		}
		s.channels[c] = &terminal{width: 80, height: 24, env: map[string]string{}}
		return nil
	}
	t := s.channels[c]
	if t == nil {
		return nil
	}
	if ev.Type == 92 || ev.Type == 97 && p.Direction == libplugin.PacketDirection_TO_DOWNSTREAM {
		delete(s.channels, c)
		if t.cast != nil {
			return t.cast.Close()
		}
		return nil
	}
	if p.Direction == libplugin.PacketDirection_TO_DOWNSTREAM && (ev.Type == 94 || ev.Type == 95) {
		if s.format == "typescript" {
			if s.out == nil {
				s.out, err = s.create(s.id + ".typescript")
				if err != nil {
					return err
				}
				s.timing, err = s.create(s.id + ".timing")
				if err != nil {
					return err
				}
				if _, err = fmt.Fprintf(s.out, "Script started on %d\n", p.UnixNanos/1e9); err != nil {
					return err
				}
				s.last = p.UnixNanos
			}
			if _, err = fmt.Fprintf(s.timing, "%.6f %d\n", elapsed(s.last, p.UnixNanos), len(ev.Data)); err != nil {
				return err
			}
			s.last = p.UnixNanos
			_, err = s.out.Write(ev.Data)
			return err
		}
		return t.event(p.UnixNanos, "o", string(ev.Data))
	}
	if p.Direction != libplugin.PacketDirection_TO_UPSTREAM || ev.Type != 98 {
		return nil
	}
	switch ev.Request {
	case "env":
		var v struct{ Key, Value string }
		if err := ssh.Unmarshal(ev.Data, &v); err != nil {
			return err
		}
		t.env[v.Key] = v.Value
	case "pty-req":
		var v struct {
			Term       string
			W, H, X, Y uint32
			Modes      string
		}
		if err := ssh.Unmarshal(ev.Data, &v); err != nil {
			return err
		}
		t.width, t.height = v.W, v.H
		t.env["TERM"] = v.Term
	case "window-change":
		var v struct{ W, H, X, Y uint32 }
		if err := ssh.Unmarshal(ev.Data, &v); err != nil {
			return err
		}
		t.width, t.height = v.W, v.H
		return t.event(p.UnixNanos, "r", fmt.Sprintf("%dx%d", v.W, v.H))
	case "subsystem":
		c.Ignore()
		delete(s.channels, c)
		if t.cast != nil {
			return t.cast.Close()
		}
	case "shell", "exec":
		if s.format != "asciicast" || t.cast != nil {
			return nil
		}
		name := fmt.Sprintf("%s-%s-channel-%d", s.id, ev.Request, c.IDs[0])
		t.cast, err = s.create(name + ".cast")
		if errors.Is(err, os.ErrExist) {
			t.cast, err = s.create(fmt.Sprintf("%s-%d.cast", name, p.Sequence))
		}
		if err != nil {
			return err
		}
		t.start = p.UnixNanos
		return json.NewEncoder(t.cast).Encode(map[string]any{"version": 2, "width": t.width, "height": t.height, "timestamp": p.UnixNanos / 1e9, "env": t.env})
	}
	return nil
}

func elapsed(start, end int64) float64 { return float64(max(int64(0), end-start)) / 1e9 }
func (t *terminal) event(now int64, kind, data string) error {
	if t.cast == nil {
		return nil
	}
	return json.NewEncoder(t.cast).Encode([]any{elapsed(t.start, now), kind, data})
}
