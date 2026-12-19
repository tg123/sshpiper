package main

import (
	"fmt"
	"io"
	"os"
	"path"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	msgChannelData = 94
)

type channelData struct {
	Recipient uint32 `sshtype:"94"`
	Data      []byte
}

type filePtyLogger struct {
	typescript *os.File
	timing     *os.File

	oldtime time.Time
}

// newFilePtyLogger creates a recorder that writes .typescript/.timing files
// under outputdir, a subdirectory name relative to root. root is opened on
// the configured screen recording root (see daemon.recordRoot); every file
// this logger opens goes through root.OpenFile so that even if outputdir
// contains a symlink planted by an attacker, the write cannot escape root.
func newFilePtyLogger(root *os.Root, outputdir string) (*filePtyLogger, error) {
	now := time.Now()

	filename := fmt.Sprintf("%d", now.Unix())

	typescript, err := root.OpenFile(path.Join(outputdir, fmt.Sprintf("%v.typescript", filename)), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}

	_, err = fmt.Fprintf(typescript, "Script started on %v\n", now.Format(time.ANSIC))
	if err != nil {
		return nil, err
	}

	timing, err := root.OpenFile(path.Join(outputdir, fmt.Sprintf("%v.timing", filename)), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}

	return &filePtyLogger{
		typescript: typescript,
		timing:     timing,
		oldtime:    time.Now(),
	}, nil
}

func (l *filePtyLogger) loggingTty(msg []byte) error {
	if len(msg) == 0 {
		return io.ErrUnexpectedEOF
	}
	if msg[0] == msgChannelData {
		var data channelData
		if err := ssh.Unmarshal(msg, &data); err != nil {
			return err
		}

		now := time.Now()

		delta := now.Sub(l.oldtime)

		// see term-utils/script.c
		if _, err := fmt.Fprintf(l.timing, "%v.%06v %v\n", int64(delta/time.Second), int64(delta%time.Second/time.Microsecond), len(data.Data)); err != nil {
			return err
		}

		l.oldtime = now

		_, err := l.typescript.Write(data.Data)
		return err
	}

	return nil
}

func (l *filePtyLogger) Close() (err error) {
	// if _, err = ; err != nil {
	// return err
	// }
	_, _ = fmt.Fprintf(l.typescript, "Script done on %v\n", time.Now().Format(time.ANSIC))

	l.typescript.Close()
	l.timing.Close()

	return nil // TODO
}
