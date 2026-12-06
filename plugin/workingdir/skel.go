package main

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/tg123/sshpiper/libplugin"
	"github.com/tg123/sshpiper/libplugin/skel"
)

type workdingdirFactory struct {
	root            string
	noPasswordAuth  bool
	noCheckPerm     bool
	strictHostKey   bool
	recursiveSearch bool
}

type skelpipeWrapper struct {
	dir *workingdir

	host     string
	username string
	keyAuth  bool
}

type skelpipeFromWrapper struct {
	skelpipeWrapper
}

type skelpipePasswordWrapper struct {
	skelpipeFromWrapper
}

type skelpipePublicKeyWrapper struct {
	skelpipeFromWrapper
}

type skelpipeToWrapper struct {
	skelpipeWrapper
}

type skelpipeToPasswordWrapper struct {
	skelpipeToWrapper
}

type skelpipeToPrivateKeyWrapper struct {
	skelpipeToWrapper
}

func (s *skelpipeWrapper) From() []skel.SkelPipeFrom {
	w := skelpipeFromWrapper{
		skelpipeWrapper: *s,
	}

	if s.keyAuth {
		return []skel.SkelPipeFrom{&skelpipePublicKeyWrapper{
			skelpipeFromWrapper: w,
		}}
	} else {
		return []skel.SkelPipeFrom{&skelpipePasswordWrapper{
			skelpipeFromWrapper: w,
		}}
	}
}

func (s *skelpipeToWrapper) User(conn libplugin.ConnMetadata) string {
	return s.username
}

func (s *skelpipeToWrapper) Host(conn libplugin.ConnMetadata) string {
	return s.host
}

func (s *skelpipeToWrapper) KnownHosts(conn libplugin.ConnMetadata) ([]byte, error) {
	if !s.dir.Strict {
		return nil, nil
	}
	return s.dir.Readfile(userKnownHosts)
}

func (s *skelpipeFromWrapper) MatchConn(conn libplugin.ConnMetadata) (skel.SkelPipeTo, error) {
	if s.keyAuth {
		return &skelpipeToPrivateKeyWrapper{
			skelpipeToWrapper: skelpipeToWrapper(*s),
		}, nil
	}

	return &skelpipeToPasswordWrapper{
		skelpipeToWrapper: skelpipeToWrapper(*s),
	}, nil
}

func (s *skelpipePasswordWrapper) TestPassword(conn libplugin.ConnMetadata, password []byte) (bool, error) {
	return true, nil // The upstream verifies the forwarded password.
}

func (s *skelpipePublicKeyWrapper) AuthorizedKeys(conn libplugin.ConnMetadata) ([]byte, error) {
	return s.dir.Readfile(userAuthorizedKeysFile)
}

func (s *skelpipePublicKeyWrapper) TrustedUserCAKeys(conn libplugin.ConnMetadata) ([]byte, error) {
	return nil, nil // TODO support this
}

func (s *skelpipeToPrivateKeyWrapper) PrivateKey(conn libplugin.ConnMetadata) ([]byte, []byte, error) {
	k, err := s.dir.Readfile(userKeyFile)
	if err != nil {
		return nil, nil, err
	}

	return k, nil, nil
}

func (s *skelpipeToPasswordWrapper) OverridePassword(conn libplugin.ConnMetadata) ([]byte, error) {
	return nil, nil
}

func (wf *workdingdirFactory) userDir(user string) (string, error) {
	if !isUsernameSecure(user) {
		return "", fmt.Errorf("bad username: %q", user)
	}
	return filepath.Join(wf.root, user), nil
}

// An upstream file claims the account even if its credentials are invalid.
// Do not use listPipe's legacy "skip unusable route" behavior for ownership.
func (wf *workdingdirFactory) lookup(conn *libplugin.ConnMeta) (libplugin.RouteDecision, error) {
	userdir, err := wf.userDir(conn.User())
	if err != nil {
		return libplugin.RouteDecision_DENY, err
	}
	if root, err := os.Stat(wf.root); err != nil || !root.IsDir() {
		return libplugin.RouteDecision_DENY, fmt.Errorf("workingdir root is not accessible: %s", wf.root)
	}
	found := false
	err = filepath.WalkDir(userdir, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			if path == userdir && os.IsNotExist(walkErr) {
				return nil
			}
			return walkErr
		}
		if !entry.IsDir() {
			return nil
		}
		if _, err := os.Lstat(filepath.Join(path, userUpstreamFile)); err == nil {
			found = true
			return filepath.SkipAll
		} else if !os.IsNotExist(err) {
			return err
		}
		if !wf.recursiveSearch {
			return filepath.SkipDir
		}
		return nil
	})
	if err != nil {
		return libplugin.RouteDecision_DENY, err
	}
	if found {
		return libplugin.RouteDecision_CLAIM, nil
	}
	return libplugin.RouteDecision_NO_MATCH, nil
}

func (wf *workdingdirFactory) listPipe(conn libplugin.ConnMetadata) ([]skel.SkelPipe, error) {
	userdir, err := wf.userDir(conn.User())
	if err != nil {
		return nil, err
	}

	var pipes []skel.SkelPipe
	_ = filepath.Walk(userdir, func(path string, info os.FileInfo, err error) (stop error) {
		slog.Info("search upstreams in path", "path", path)
		if err != nil {
			slog.Info("error walking path", "error", err)
			return
		}

		if !info.IsDir() {
			return
		}

		if !wf.recursiveSearch {
			stop = fmt.Errorf("stop")
		}

		w := &workingdir{
			Path:        path,
			NoCheckPerm: wf.noCheckPerm,
			Strict:      wf.strictHostKey,
		}

		data, err := w.Readfile(userUpstreamFile)
		if err != nil {
			slog.Info("error reading upstream file", "error", err, "path", w.Path)
			return
		}

		host, user, err := parseUpstreamFile(string(data))
		if err != nil {
			slog.Info("ignore upstream folder", "path", w.Path, "reason", err)
			return
		}

		keyAuth, err := w.usesKeyAuth()
		if err != nil {
			slog.Info("ignore upstream folder", "path", w.Path, "reason", err)
			return
		}

		pipes = append(pipes, &skelpipeWrapper{
			dir:      w,
			host:     host,
			username: user,
			keyAuth:  keyAuth,
		})

		return
	})

	return pipes, nil
}
