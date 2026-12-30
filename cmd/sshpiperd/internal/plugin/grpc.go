package plugin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/exec"
	"uuid"

	"github.com/tg123/remotesigner"
	"github.com/tg123/remotesigner/grpcsigner"
	"github.com/tg123/sshpiper/libplugin"
	"github.com/tg123/sshpiper/libplugin/connovergrpc"
	"github.com/tg123/sshpiper/libplugin/ioconn"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type GrpcPluginConfig struct {
	ssh.PiperConfig

	PipeCreateErrorCallback func(conn net.Conn, err error)
	PipeStartCallback       func(conn ssh.ConnMetadata, challengeCtx ssh.ChallengeContext)
	PipeErrorCallback       func(conn ssh.ConnMetadata, challengeCtx ssh.ChallengeContext, err error)
}

type GrpcPlugin struct {
	Name         string
	OnNextPlugin func(conn ssh.ChallengeContext, upstream *libplugin.UpstreamNextPluginAuth) error

	grpcconn           *grpc.ClientConn
	client             libplugin.SshPiperPluginClient
	connClient         connovergrpc.ConnOverGrpcClient
	remotesignerClient grpcsigner.SignerClient

	hasNewConnectionCallback     bool
	hasCreateConnCallback        bool
	hasVerifyHostKeyCallback     bool
	hasVerifiedPublicKeyCallback bool
	allowedMethod                map[string]bool
}

func DialGrpc(conn *grpc.ClientConn) (*GrpcPlugin, error) {
	p := &GrpcPlugin{
		grpcconn:           conn,
		client:             libplugin.NewSshPiperPluginClient(conn),
		connClient:         connovergrpc.NewConnOverGrpcClient(conn),
		remotesignerClient: grpcsigner.NewSignerClient(conn),
	}

	return p, nil
}

func (g *GrpcPlugin) InstallPiperConfig(config *GrpcPluginConfig) error {
	cb, err := g.client.ListCallbacks(context.Background(), &libplugin.ListCallbackRequest{})
	if err != nil {
		return err
	}

	config.CreateChallengeContext = func(conn ssh.ServerPreAuthConn) (ssh.ChallengeContext, error) {
		ctx, err := g.CreateChallengeContext(conn)
		if err != nil {
			slog.Error("cannot create challenge context", "error", err)
		}
		return ctx, err
	}

	for _, c := range cb.Callbacks {
		switch c {
		case "NewConnection":
			g.hasNewConnectionCallback = true
		case "CreateConn":
			g.hasCreateConnCallback = true
		case "NextAuthMethods":
			config.NextAuthMethods = func(conn ssh.ConnMetadata, challengeCtx ssh.ChallengeContext) ([]string, error) {
				methods, err := g.NextAuthMethodsRemote(conn, challengeCtx)
				if err != nil {
					slog.Error("cannot get next auth methods", "error", err)
				}

				slog.Debug("next auth methods for downstream", "methods", methods, "downstream", conn.RemoteAddr().String(), "username", conn.User())
				return methods, err
			}

		case "NoneAuth":
			config.NoClientAuthCallback = func(conn ssh.ConnMetadata, challengeCtx ssh.ChallengeContext) (*ssh.Upstream, error) {
				slog.Debug("downstream is sending none auth", "downstream", conn.RemoteAddr().String(), "username", conn.User())
				u, err := g.NoClientAuthCallback(conn, challengeCtx)
				if err != nil {
					slog.Error("cannot create upstream with none auth", "downstream", conn.RemoteAddr().String(), "username", conn.User(), "error", err)
				}
				return u, err
			}
		case "PasswordAuth":
			config.PasswordCallback = func(conn ssh.ConnMetadata, password []byte, challengeCtx ssh.ChallengeContext) (*ssh.Upstream, error) {
				slog.Debug("downstream is sending password auth", "downstream", conn.RemoteAddr().String(), "username", conn.User())
				u, err := g.PasswordCallback(conn, password, challengeCtx)
				if err != nil {
					slog.Error("cannot create upstream with password auth", "downstream", conn.RemoteAddr().String(), "username", conn.User(), "error", err)
				}
				return u, err
			}
		case "PublicKeyAuth":
			config.PublicKeyCallback = g.PublicKeyCallback
			config.VerifiedPublicKeyCallback = func(conn ssh.ConnMetadata, key ssh.PublicKey, challengeCtx ssh.ChallengeContext) (*ssh.Upstream, error) {
				u, err := g.VerifiedPublicKeyCallback(conn, key, challengeCtx)
				if err != nil {
					slog.Error("cannot create upstream with public key auth", "downstream", conn.RemoteAddr().String(), "username", conn.User(), "error", err)
				}
				return u, err
			}
		case "PublicKeyAuthVerified":
			g.hasVerifiedPublicKeyCallback = true
		case "KeyboardInteractiveAuth":
			config.KeyboardInteractiveCallback = func(conn ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge, challengeCtx ssh.ChallengeContext) (*ssh.Upstream, error) {
				slog.Debug("downstream is sending keyboard interactive auth", "downstream", conn.RemoteAddr().String(), "username", conn.User())
				u, err := g.KeyboardInteractiveCallback(conn, challenge, challengeCtx)
				if err != nil {
					slog.Error("cannot create upstream with keyboard interactive auth", "downstream", conn.RemoteAddr().String(), "username", conn.User(), "error", err)
				}
				return u, err
			}
		case "UpstreamAuthFailure":
			config.UpstreamAuthFailureCallback = func(conn ssh.ConnMetadata, method string, err error, challengeCtx ssh.ChallengeContext) {
				slog.Debug("upstream rejected auth", "method", method, "error", err, "downstream", conn.RemoteAddr().String(), "username", conn.User())
				g.UpstreamAuthFailureCallbackRemote(conn, method, err, challengeCtx)
			}
		case "Banner":
			config.DownstreamBannerCallback = g.DownstreamBannerCallback
		case "VerifyHostKey":
			g.hasVerifyHostKeyCallback = true
		case "PipeStart":
			config.PipeStartCallback = g.PipeStartCallback
		case "PipeError":
			config.PipeErrorCallback = g.PipeErrorCallback
		case "PipeCreateError":
			config.PipeCreateErrorCallback = g.PipeCreateErrorCallback
		default:
			return fmt.Errorf("unknown callback %s", c)
		}
	}

	if g.hasVerifiedPublicKeyCallback && config.PublicKeyCallback == nil {
		return errors.New("PublicKeyAuthVerified requires PublicKeyAuth")
	}

	return nil
}

func (g *GrpcPlugin) CreatePiperConfig() (*GrpcPluginConfig, error) {
	config := &GrpcPluginConfig{}
	return config, g.InstallPiperConfig(config)
}

type PluginConnMeta struct {
	libplugin.ConnMeta
	pendingKey *pendingPublicKey

	// Env is the optional set of environment variables a plugin asked
	// the daemon to inject into the upstream session via
	// libplugin.Upstream.Env. Populated by createUpstream; consumed by
	// the daemon when wiring the env-injection hook on the PiperConn.
	Env map[string]string
}

// Authentication callbacks are serial per connection. Keep only the last
// accepted candidate, matching the SSH server's one-entry public key cache.
type pendingPublicKey struct {
	plugin   *GrpcPlugin
	user     string
	key      []byte
	upstream *libplugin.Upstream
}

// ChallengedUsername implements ssh.ChallengeContext
func (m *PluginConnMeta) ChallengedUsername() string {
	return m.UserName
}

// Meta implements ssh.ChallengeContext
func (m *PluginConnMeta) Meta() interface{} {
	return m
}

func (g *GrpcPlugin) CreateChallengeContext(conn ssh.ServerPreAuthConn) (ssh.ChallengeContext, error) {
	uiq := uuid.New()

	meta := PluginConnMeta{
		ConnMeta: libplugin.ConnMeta{
			UserName: conn.User(),
			FromAddr: conn.RemoteAddr().String(),
			UniqId:   uiq.String(),
			Metadata: make(map[string]string),
		},
	}

	return &meta, g.NewConnection(&meta)
}

func (g *GrpcPlugin) NewConnection(meta *PluginConnMeta) error {
	if g.hasNewConnectionCallback {
		_, err := g.client.NewConnection(context.Background(), &libplugin.NewConnectionRequest{
			Meta: &libplugin.ConnMeta{
				UserName: meta.UserName,
				FromAddr: meta.FromAddr,
				UniqId:   meta.UniqId,
				Metadata: meta.Metadata,
			},
		})

		return err
	}

	return nil
}

func toMeta(challengeCtx ssh.ChallengeContext, conn ssh.ConnMetadata) *libplugin.ConnMeta {
	switch meta := challengeCtx.(type) {
	case *PluginConnMeta:
		meta.UserName = conn.User()
		return &meta.ConnMeta
	case *chainConnMeta:
		meta.UserName = conn.User()
		return &meta.ConnMeta
	}

	panic("unknown challenge context")
}

func (g *GrpcPlugin) NextAuthMethodsRemote(conn ssh.ConnMetadata, challengeCtx ssh.ChallengeContext) ([]string, error) {
	meta := toMeta(challengeCtx, conn)
	reply, err := g.client.NextAuthMethods(context.Background(), &libplugin.NextAuthMethodsRequest{
		Meta: meta,
	})
	if err != nil {
		return nil, err
	}

	var methods []string

	for _, method := range reply.Methods {
		m := libplugin.AuthMethodTypeToName(method)
		if m == "" {
			continue
		}
		methods = append(methods, m)
	}

	return methods, nil
}

func (g *GrpcPlugin) UpstreamAuthFailureCallbackLocal(onn ssh.ConnMetadata, method string, err error, challengeCtx ssh.ChallengeContext) {
	noMoreMethodErr, ok := err.(ssh.NoMoreMethodsErr)
	if ok {
		for _, allowed := range noMoreMethodErr.Allowed {
			g.allowedMethod[allowed] = true
		}

		return
	}

	g.allowedMethod[method] = false
}

func (g *GrpcPlugin) UpstreamAuthFailureCallbackRemote(conn ssh.ConnMetadata, method string, err error, challengeCtx ssh.ChallengeContext) {
	noMoreMethodErr, ok := err.(ssh.NoMoreMethodsErr)
	allowed := make([]libplugin.AuthMethod, len(noMoreMethodErr.Allowed))
	if ok {
		for _, method := range noMoreMethodErr.Allowed {
			m := libplugin.AuthMethodFromName(method)
			if m == -1 {
				continue
			}

			allowed = append(allowed, m)
		}
	}

	_, _ = g.client.UpstreamAuthFailureNotice(context.Background(), &libplugin.UpstreamAuthFailureNoticeRequest{
		Meta:           toMeta(challengeCtx, conn),
		Method:         method,
		Error:          err.Error(),
		AllowedMethods: allowed,
	})
}

func (g *GrpcPlugin) createUpstream(conn ssh.ConnMetadata, challengeCtx ssh.ChallengeContext, upstream *libplugin.Upstream) (*ssh.Upstream, error) {
	if upstream.GetNextPlugin() != nil {
		if g.OnNextPlugin == nil {
			return nil, fmt.Errorf("next plugin is not supported")
		}
		return nil, g.OnNextPlugin(challengeCtx, upstream.GetNextPlugin())
	}

	meta := toMeta(challengeCtx, conn)

	// ugly way to support meta set
	if retry := upstream.GetRetryCurrentPlugin(); retry != nil {
		if meta.Metadata == nil {
			meta.Metadata = make(map[string]string)
		}

		for k, v := range retry.Meta {
			meta.Metadata[k] = v
		}

		return nil, fmt.Errorf("client retry requested")
	}

	config := ssh.ClientConfig{
		User:            upstream.UserName,
		HostKeyCallback: g.buildHostKeyCallback(meta, upstream),
	}

	config.SetDefaults()

	auth := make([]string, 0)
	if upstream.GetNone() != nil {
		config.Auth = append(config.Auth, ssh.NoneAuth())
		auth = append(auth, "none")
	}

	if a := upstream.GetPassword(); a != nil {
		config.Auth = append(config.Auth, ssh.Password(a.GetPassword()))
		auth = append(auth, "password")
	}

	if a := upstream.GetPrivateKey(); a != nil {
		private, err := ssh.ParsePrivateKey(a.GetPrivateKey())
		if err != nil {
			return nil, err
		}

		if caPublicKeyByte := a.GetCaPublicKey(); caPublicKeyByte != nil {
			caPublicKey, _, _, _, err := ssh.ParseAuthorizedKey(caPublicKeyByte)
			if err != nil {
				return nil, err
			}

			caCertificate, ok := caPublicKey.(*ssh.Certificate)
			if !ok {
				return nil, fmt.Errorf("failed to convert the caPublicKey to an ssh.Certificate")
			}

			private, err = ssh.NewCertSigner(caCertificate, private)
			if err != nil {
				return nil, err
			}
		}

		config.Auth = append(config.Auth, ssh.PublicKeys(private))
		auth = append(auth, "privatekey")
	}

	if a := upstream.GetRemoteSigner(); a != nil {
		rs := remotesigner.New(grpcsigner.New(g.remotesignerClient, a.Meta))
		signer, err := ssh.NewSignerFromSigner(rs)
		if err != nil {
			return nil, err
		}

		config.Auth = append(config.Auth, ssh.PublicKeys(signer))
		auth = append(auth, "remotesigner")
	}

	upstreamUri := upstream.GetOrGenerateUri()

	if len(config.Auth) == 0 {
		slog.Warn("no auth method found, adding none auth", "downstream", conn.RemoteAddr().String(), "upstream", upstreamUri)
		auth = append(auth, "none")
		config.Auth = append(config.Auth, ssh.NoneAuth())
	}

	upstreamConn, addr, err := g.dialUpstream(upstreamUri)
	if err != nil {
		return nil, err
	}

	slog.Debug("connecting to upstream", "user", config.User, "upstream", upstreamConn.RemoteAddr().String(), "auth", auth)

	// Always (re)set env so a retry / later auth attempt on the same
	// ChallengeContext can't inherit a previous attempt's env.
	setUpstreamEnv(challengeCtx, upstream.GetEnv())

	return &ssh.Upstream{
		Conn:         upstreamConn,
		Address:      addr,
		ClientConfig: config,
	}, nil
}

func (g *GrpcPlugin) dialUpstream(uri string) (net.Conn, string, error) {
	var addr string
	var network string

	if len(uri) == 0 {
		return nil, "", fmt.Errorf("empty upstream uri")
	}

	if g.hasCreateConnCallback {
		conn, err := connovergrpc.DialContext(context.Background(), g.connClient, uri)
		if err != nil {
			return nil, "", err
		}

		addr = uri
		if u, err := url.Parse(uri); err == nil && u.Host != "" {
			addr = u.Host
		}

		return conn, addr, nil
	}

	u, err := url.Parse(uri)
	if err != nil {
		return nil, "", fmt.Errorf("invalid upstream uri: %w", err)
	}

	network = u.Scheme
	addr = u.Host
	if addr == "" {
		addr = u.Opaque
	}
	if addr == "" {
		return nil, "", fmt.Errorf("invalid upstream uri, missing address: %s", uri)
	}

	upstreamConn, err := net.Dial(network, addr)
	if err != nil {
		return nil, "", err
	}

	return upstreamConn, addr, nil
}

func (g *GrpcPlugin) buildHostKeyCallback(meta *libplugin.ConnMeta, upstream *libplugin.Upstream) ssh.HostKeyCallback {
	if g.hasVerifyHostKeyCallback {
		return func(hostname string, addr net.Addr, key ssh.PublicKey) error {
			verify, err := g.client.VerifyHostKey(context.Background(), &libplugin.VerifyHostKeyRequest{
				Meta:       meta,
				Hostname:   hostname,
				Netaddress: addr.String(),
				Key:        key.Marshal(),
			})
			if err != nil {
				return err
			}
			if !verify.Verified {
				return fmt.Errorf("host key verification failed")
			}
			return nil
		}
	}

	data := upstream.GetKnownHostsData()
	if len(data) == 0 {
		// Empty known_hosts_data (and no VerifyHostKey callback) means the
		// plugin opted out of host key verification. Replaces the deprecated
		// ignore_host_key flag.
		slog.Warn("host key verification disabled: plugin provided no VerifyHostKey callback and empty known_hosts_data", "user", meta.GetUserName(), "from", meta.GetFromAddr())
		return ssh.InsecureIgnoreHostKey()
	}

	cb, err := knownhosts.NewFromReader(bytes.NewReader(data))
	if err != nil {
		return func(string, net.Addr, ssh.PublicKey) error {
			return fmt.Errorf("failed to parse known_hosts data: %w", err)
		}
	}
	return cb
}

func (g *GrpcPlugin) NoClientAuthCallback(conn ssh.ConnMetadata, challengeCtx ssh.ChallengeContext) (*ssh.Upstream, error) {
	meta := toMeta(challengeCtx, conn)
	reply, err := g.client.NoneAuth(context.Background(), &libplugin.NoneAuthRequest{
		Meta: meta,
	})
	if err != nil {
		return nil, err
	}

	return g.createUpstream(conn, challengeCtx, reply.Upstream)
}

func (g *GrpcPlugin) PasswordCallback(conn ssh.ConnMetadata, password []byte, challengeCtx ssh.ChallengeContext) (*ssh.Upstream, error) {
	meta := toMeta(challengeCtx, conn)
	reply, err := g.client.PasswordAuth(context.Background(), &libplugin.PasswordAuthRequest{
		Meta:     meta,
		Password: password,
	})
	if err != nil {
		return nil, err
	}

	return g.createUpstream(conn, challengeCtx, reply.Upstream)
}

func (g *GrpcPlugin) PublicKeyCallback(conn ssh.ConnMetadata, key ssh.PublicKey, challengeCtx ssh.ChallengeContext) (*ssh.Upstream, error) {
	meta := challengeCtx.Meta().(*PluginConnMeta)
	meta.pendingKey = nil
	wireKey := key.Marshal()
	reply, err := g.client.PublicKeyAuth(context.Background(), &libplugin.PublicKeyAuthRequest{
		Meta:      toMeta(challengeCtx, conn),
		PublicKey: wireKey,
	})
	if err != nil {
		slog.Debug("public key policy rejected", "downstream", conn.RemoteAddr().String(), "username", conn.User(), "error", err)
		return nil, err
	}

	pending := &pendingPublicKey{plugin: g, user: conn.User(), key: wireKey}
	if !g.hasVerifiedPublicKeyCallback {
		pending.upstream = reply.GetUpstream()
		if pending.upstream == nil {
			return nil, errors.New("PublicKeyAuth returned no upstream")
		}
	}
	meta.pendingKey = pending
	return nil, nil
}

func (g *GrpcPlugin) VerifiedPublicKeyCallback(conn ssh.ConnMetadata, key ssh.PublicKey, challengeCtx ssh.ChallengeContext) (*ssh.Upstream, error) {
	meta := challengeCtx.Meta().(*PluginConnMeta)
	pending := meta.pendingKey
	meta.pendingKey = nil
	if pending == nil || pending.plugin != g || pending.user != conn.User() || !bytes.Equal(pending.key, key.Marshal()) {
		return nil, errors.New("verified public key does not match pending policy decision")
	}

	upstream := pending.upstream
	if g.hasVerifiedPublicKeyCallback {
		reply, err := g.client.PublicKeyAuthVerified(context.Background(), &libplugin.PublicKeyAuthRequest{
			Meta:      toMeta(challengeCtx, conn),
			PublicKey: pending.key,
		})
		if err != nil {
			return nil, err
		}
		upstream = reply.GetUpstream()
		if upstream == nil {
			return nil, errors.New("PublicKeyAuthVerified returned no upstream")
		}
	}

	return g.createUpstream(conn, challengeCtx, upstream)
}

func (g *GrpcPlugin) KeyboardInteractiveCallback(conn ssh.ConnMetadata, client ssh.KeyboardInteractiveChallenge, challengeCtx ssh.ChallengeContext) (*ssh.Upstream, error) {
	stream, err := g.client.KeyboardInteractiveAuth(context.Background())
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = stream.CloseSend()
	}()

	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			return nil, nil
		}

		if err != nil {
			return nil, err
		}

		if r := msg.GetPromptRequest(); r != nil {
			var questions []string
			var echo []bool

			for _, q := range r.GetQuestions() {
				questions = append(questions, q.GetText())
				echo = append(echo, q.GetEcho())
			}

			ans, err := client(r.GetName(), r.GetInstruction(), questions, echo)
			if err != nil {
				return nil, err
			}

			if len(questions) > 0 {
				if err := stream.Send(&libplugin.KeyboardInteractiveAuthMessage{
					Message: &libplugin.KeyboardInteractiveAuthMessage_UserResponse{
						UserResponse: &libplugin.KeyboardInteractiveUserResponse{
							Answers: ans,
						},
					},
				}); err != nil {
					return nil, err
				}
			}
		} else if r := msg.GetMetaRequest(); r != nil {
			meta := toMeta(challengeCtx, conn)
			if err := stream.Send(&libplugin.KeyboardInteractiveAuthMessage{
				Message: &libplugin.KeyboardInteractiveAuthMessage_MetaResponse{
					MetaResponse: &libplugin.KeyboardInteractiveMetaResponse{
						Meta: meta,
					},
				},
			}); err != nil {
				return nil, err
			}

		} else if r := msg.GetFinishRequest(); r != nil {
			if r.GetUpstream() != nil {
				return g.createUpstream(conn, challengeCtx, r.GetUpstream())
			}

			return nil, fmt.Errorf("auth failed: finish req does not contain upstream")
		}
	}
}

func (g *GrpcPlugin) DownstreamBannerCallback(conn ssh.ConnMetadata, challengeCtx ssh.ChallengeContext) string {
	meta := toMeta(challengeCtx, conn)
	reply, err := g.client.Banner(context.Background(), &libplugin.BannerRequest{
		Meta: meta,
	})
	if err != nil {
		slog.Debug("failed to get banner", "error", err)
		return ""
	}

	return reply.GetMessage()
}

func (g *GrpcPlugin) PipeCreateErrorCallback(conn net.Conn, err error) {
	_, _ = g.client.PipeCreateErrorNotice(context.Background(), &libplugin.PipeCreateErrorNoticeRequest{
		FromAddr: conn.RemoteAddr().String(),
		Error:    err.Error(),
	})
}

func (g *GrpcPlugin) PipeStartCallback(conn ssh.ConnMetadata, challengeCtx ssh.ChallengeContext) {
	meta := toMeta(challengeCtx, conn)
	_, _ = g.client.PipeStartNotice(context.Background(), &libplugin.PipeStartNoticeRequest{
		Meta: meta,
	})
}

func (g *GrpcPlugin) PipeErrorCallback(conn ssh.ConnMetadata, challengeCtx ssh.ChallengeContext, pipeerr error) {
	meta := toMeta(challengeCtx, conn)
	_, _ = g.client.PipeErrorNotice(context.Background(), &libplugin.PipeErrorNoticeRequest{
		Meta:  meta,
		Error: pipeerr.Error(),
	})
}

func (g *GrpcPlugin) RecvLogs(writer io.Writer, level string) error {
	uid := uuid.New()

	stream, err := g.client.Logs(context.Background(), &libplugin.StartLogRequest{
		UniqId: uid.String(),
		Level:  level,
		Tty:    checkIfTerminal(writer),
	})
	if err != nil {
		return err
	}

	for {
		line, err := stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}

			slog.Error("recv log error", "error", err)
			return err
		}

		fmt.Fprintln(writer, line.GetMessage())
	}
}

type CmdPlugin struct {
	GrpcPlugin
	Quit <-chan error
}

func DialCmd(cmd *exec.Cmd) (*CmdPlugin, error) {
	cmdconn, stderr, err := ioconn.DialCmd(cmd)
	if err != nil {
		return nil, err
	}

	go func() {
		_, _ = io.Copy(os.Stderr, stderr)
	}()

	ch := make(chan error, 1)
	go func() {
		ch <- cmd.Wait()
	}()

	// this dummy 127.0.0.1 is not used
	conn, err := grpc.NewClient("127.0.0.1", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(_ context.Context, _ string) (net.Conn, error) {
		return cmdconn, nil
	}))
	if err != nil {
		return nil, err
	}

	g, err := DialGrpc(conn)
	if err != nil {
		return nil, err
	}

	return &CmdPlugin{GrpcPlugin: *g, Quit: ch}, nil
}

func GetUniqueID(ctx ssh.ChallengeContext) string {
	switch meta := ctx.(type) {
	case *PluginConnMeta:
		return meta.UniqId
	case *chainConnMeta:
		return meta.UniqId
	}
	panic("unknown challenge context")
}

// UpstreamEnv returns the env vars (if any) a plugin asked to inject
// into the upstream session for the connection bound to ctx.
func UpstreamEnv(ctx ssh.ChallengeContext) map[string]string {
	switch meta := ctx.(type) {
	case *PluginConnMeta:
		return meta.Env
	case *chainConnMeta:
		return meta.Env
	}
	return nil
}

func setUpstreamEnv(ctx ssh.ChallengeContext, env map[string]string) {
	var cp map[string]string
	if len(env) > 0 {
		cp = make(map[string]string, len(env))
		for k, v := range env {
			cp[k] = v
		}
	}
	switch meta := ctx.(type) {
	case *PluginConnMeta:
		meta.Env = cp
	case *chainConnMeta:
		meta.Env = cp
	}
}
