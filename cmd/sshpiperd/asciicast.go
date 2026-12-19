package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	msgChannelRequest     = 98
	msgChannelOpenConfirm = 91
)

func jsonEscape(i string) string {
	b, err := json.Marshal(i)
	if err != nil {
		panic(err)
	}
	s := string(b)
	return s[1 : len(s)-1]
}

type asciicastLogger struct {
	mu           sync.Mutex // The two pipe directions run in separate goroutines.
	starttime    time.Time
	envs         map[string]string
	initWidth    uint32
	initHeight   uint32
	channels     map[uint32]*os.File
	channelIDMap map[uint32]uint32
	root         *os.Root
	recorddir    string
	prefix       string // prefix for the output file
}

// newAsciicastLogger creates a recorder that writes .cast files under
// recorddir, a subdirectory name relative to root. root is opened on the
// configured screen recording root (see daemon.recordRoot); every file this
// logger opens goes through root.OpenFile so that even if recorddir
// contains a symlink planted by an attacker, the write cannot escape root.
func newAsciicastLogger(root *os.Root, recorddir string, prefix string) *asciicastLogger {
	return &asciicastLogger{
		envs:         make(map[string]string),
		root:         root,
		recorddir:    recorddir,
		channels:     make(map[uint32]*os.File),
		channelIDMap: make(map[uint32]uint32),
		prefix:       prefix,
	}
}

func (l *asciicastLogger) uphook(msg []byte) error {
	if len(msg) == 0 {
		return io.ErrUnexpectedEOF
	}
	switch msg[0] {
	case msgChannelData:
		var data channelData
		if err := ssh.Unmarshal(msg, &data); err != nil {
			return err
		}

		l.mu.Lock()
		defer l.mu.Unlock()
		f, ok := l.channels[data.Recipient]
		if ok {
			t := time.Since(l.starttime).Seconds()
			_, err := fmt.Fprintf(f, "[%v,\"o\",\"%s\"]\n", t, jsonEscape(string(data.Data)))
			return err
		}
	case msgChannelOpenConfirm:
		var confirm struct {
			Recipient     uint32 `sshtype:"91"`
			Sender        uint32
			InitialWindow uint32
			MaximumPacket uint32
			Extra         []byte `ssh:"rest"`
		}
		if err := ssh.Unmarshal(msg, &confirm); err != nil {
			return err
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		l.channelIDMap[confirm.Sender] = confirm.Recipient
	}
	return nil
}

func (l *asciicastLogger) downhook(msg []byte) error {
	if len(msg) == 0 {
		return io.ErrUnexpectedEOF
	}
	if msg[0] != msgChannelRequest {
		return nil
	}
	var req struct {
		Recipient uint32 `sshtype:"98"`
		Type      string
		WantReply bool
		Payload   []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(msg, &req); err != nil {
		return err
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.channels == nil {
		return os.ErrClosed
	}
	switch req.Type {
	case "pty-req":
		var pty struct {
			Term                    string
			Width, Height           uint32
			PixelWidth, PixelHeight uint32
			Modes                   []byte
		}
		if err := ssh.Unmarshal(req.Payload, &pty); err != nil {
			return err
		}
		l.initWidth, l.initHeight = pty.Width, pty.Height
		l.envs["TERM"] = pty.Term
	case "env":
		var env struct{ Name, Value string }
		if err := ssh.Unmarshal(req.Payload, &env); err != nil {
			return err
		}
		l.envs[env.Name] = env.Value
	case "window-change":
		var size struct{ Width, Height, PixelWidth, PixelHeight uint32 }
		if err := ssh.Unmarshal(req.Payload, &size); err != nil {
			return err
		}
		if id, ok := l.channelIDMap[req.Recipient]; ok {
			if f := l.channels[id]; f != nil {
				t := time.Since(l.starttime).Seconds()
				_, err := fmt.Fprintf(f, "[%v,\"r\", \"%vx%v\"]\n", t, size.Width, size.Height)
				return err
			}
		}
	case "shell", "exec":
		if req.Type == "exec" {
			var exec struct{ Command []byte }
			if err := ssh.Unmarshal(req.Payload, &exec); err != nil {
				return err
			}
		} else if len(req.Payload) != 0 {
			return fmt.Errorf("unexpected payload for shell request")
		}
		clientChannelID, ok := l.channelIDMap[req.Recipient]
		if !ok {
			return fmt.Errorf("no confirmed channel for recording request on channel %d", req.Recipient)
		}
		jsonEnvs, err := json.Marshal(l.envs)
		if err != nil {
			return err
		}

		f, err := l.root.OpenFile(
			path.Join(l.recorddir, fmt.Sprintf("%s%s-channel-%d.cast", l.prefix, req.Type, clientChannelID)),
			os.O_WRONLY|os.O_CREATE|os.O_TRUNC,
			0o600,
		)
		if err != nil {
			return err
		}

		l.channels[clientChannelID] = f
		l.starttime = time.Now()
		_, err = fmt.Fprintf(
			f,
			"{\"version\": 2, \"width\": %d, \"height\": %d, \"timestamp\": %d, \"env\": %v}\n",
			l.initWidth,
			l.initHeight,
			l.starttime.Unix(),
			string(jsonEnvs),
		)
		return err
	}
	return nil
}

func (l *asciicastLogger) Close() (err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, f := range l.channels {
		_ = f.Close()
	}
	l.channels = nil
	return nil
}
