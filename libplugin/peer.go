package libplugin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// PeerConfig uses the existing typed callbacks for a claimed route, banner,
// connection checks and pipe notices. A challenge cannot return an upstream,
// an answer or an arbitrary fact: only its successful completion is attested.
type PeerConfig struct {
	// SupportsV1 is only for peers that also implement a complete v1 chain
	// configuration. Otherwise an older daemon must not skip v2-only checks.
	SupportsV1 bool
	Lookup     func(*ConnMeta) (RouteDecision, error)
	Challenge  func(*ConnMeta, KeyboardInteractiveChallenge) error
	AuthFailed func(*AuthFailureEvent)
	// Packet hooks require an explicit operator grant for this instance.
	FilterPacket   func(context.Context, *PacketSample) (*FilterResult, error)
	ObservePackets func(PacketStream) error
	// Recover handles a gap in outcome delivery, followed by the current open
	// pipes if both lifecycle callbacks are subscribed and either was lost.
	// Inventory and subsequent starts can name the same connection.
	Recover func(*OutcomeRecovery)
	Topics  map[string]func(context.Context, *PluginMessage) error
	// Register may narrow the offered registration using the read-only history.
	Register func(*RegisterRequest, *Registration) error
	// Start runs after registration. The host remains valid for the stream's
	// lifetime; startup fails if Start returns an error.
	Start func(context.Context, *PeerHost) error
}

// VerifiedByInstance reports a completed challenge for this connection and username.
func (c *AuthContext) VerifiedByInstance(id string) bool {
	return slices.Contains(c.GetVerifiedBy(), id)
}

type peerServer struct {
	UnimplementedPluginV2Server
	*server
}

func (s *peerServer) Register(ctx context.Context, req *RegisterRequest) (*Registration, error) {
	if req.Version != 2 {
		return nil, status.Error(codes.FailedPrecondition, "unsupported registration version")
	}
	p := s.config.Peer
	reg := &Registration{HostStream: p.Start != nil}
	if p.FilterPacket != nil {
		reg.Callbacks = append(reg.Callbacks, "packet.filter")
	}
	if p.ObservePackets != nil {
		reg.Callbacks = append(reg.Callbacks, "packet.observe")
	}
	if p.Lookup != nil {
		reg.Callbacks = append(reg.Callbacks, "route.lookup", "route.auth")
	}
	if p.Challenge != nil {
		reg.Callbacks = append(reg.Callbacks, "auth.challenge")
	}
	if p.AuthFailed != nil || s.config.UpstreamAuthFailureCallback != nil {
		reg.Callbacks = append(reg.Callbacks, "auth.failed")
	}
	for _, op := range s.typedCallbacks() {
		switch op {
		case "NewConnection":
			reg.Callbacks = append(reg.Callbacks, "connection.check")
		case "Banner":
			reg.Callbacks = append(reg.Callbacks, "auth.banner")
		case "PipeCreateError":
			reg.Callbacks = append(reg.Callbacks, "pipe.create_failed")
		case "PipeStart":
			reg.Callbacks = append(reg.Callbacks, "pipe.started")
		case "PipeError":
			reg.Callbacks = append(reg.Callbacks, "pipe.closed")
		case "UpstreamAuthFailure":
		default:
			if p.Lookup != nil {
				reg.RouteOperations = append(reg.RouteOperations, op)
			}
		}
	}
	for topic, handler := range p.Topics {
		if handler == nil {
			return nil, fmt.Errorf("nil handler for topic %q", topic)
		}
		reg.Topics = append(reg.Topics, topic)
	}
	sort.Strings(reg.Topics)
	if p.Register != nil {
		if err := p.Register(req, reg); err != nil {
			return nil, status.Error(codes.FailedPrecondition, err.Error())
		}
	}
	return reg, nil
}

func (s *peerServer) Lookup(_ context.Context, req *LookupRequest) (*LookupResponse, error) {
	if s.config.Peer.Lookup == nil {
		return nil, status.Error(codes.Unimplemented, "no route.lookup")
	}
	decision, err := s.config.Peer.Lookup(req.Meta)
	if err != nil {
		return nil, err
	}
	return &LookupResponse{Decision: decision}, nil
}

func (s *peerServer) Challenge(stream PluginV2_ChallengeServer) error {
	if s.config.Peer.Challenge == nil {
		return status.Error(codes.Unimplemented, "no auth.challenge")
	}
	meta, prompt, err := interactiveExchange(stream)
	if err != nil {
		return err
	}
	if err := s.config.Peer.Challenge(meta, prompt); err != nil {
		return err
	}
	return stream.Send(&KeyboardInteractiveAuthMessage{
		Message: &KeyboardInteractiveAuthMessage_ChallengePassed{ChallengePassed: &ChallengePassed{}},
	})
}

func (s *peerServer) AuthFailed(ctx context.Context, event *AuthFailureEvent) (*Ack, error) {
	if cb := s.config.Peer.AuthFailed; cb != nil {
		cb(event)
	}
	if event.Upstream && s.config.UpstreamAuthFailureCallback != nil {
		_, err := s.UpstreamAuthFailureNotice(ctx, &UpstreamAuthFailureNoticeRequest{
			Meta: event.Meta, Method: event.Method, AllowedMethods: event.AllowedMethods, Error: "upstream authentication rejected",
		})
		if err != nil {
			return nil, err
		}
	}
	return &Ack{}, nil
}

func (s *peerServer) Recover(stream PluginV2_RecoverServer) error {
	for {
		item, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return stream.SendAndClose(&Ack{})
		}
		if err != nil {
			return err
		}
		if cb := s.config.Peer.Recover; cb != nil {
			cb(item)
		}
	}
}

func (s *peerServer) Deliver(ctx context.Context, msg *PluginMessage) (*Ack, error) {
	cb := s.config.Peer.Topics[msg.Topic]
	if cb == nil {
		return nil, status.Error(codes.NotFound, "no subscription for topic")
	}
	if err := cb(ctx, msg); err != nil {
		return nil, err
	}
	return &Ack{}, nil
}

// PacketStream is read-only. Consume through the explicit Finished batch;
// an earlier EOF or RPC error means this pipe's capture is incomplete.
type PacketStream interface {
	Context() context.Context
	Recv() (*PacketBatch, error)
}

func (s *peerServer) FilterPacket(ctx context.Context, packet *PacketSample) (*FilterResult, error) {
	if cb := s.config.Peer.FilterPacket; cb != nil {
		return cb(ctx, packet)
	}
	return nil, status.Error(codes.Unimplemented, "no packet.filter")
}

func (s *peerServer) ObservePackets(stream PluginV2_ObservePacketsServer) error {
	if cb := s.config.Peer.ObservePackets; cb != nil {
		if err := cb(stream); err != nil {
			return err
		}
		return stream.SendAndClose(&Ack{})
	}
	return status.Error(codes.Unimplemented, "no packet.observe")
}

type hostCall struct {
	request *HostRequest
	result  chan *HostReply
}

type GlobalContext struct {
	done  <-chan struct{}
	calls chan<- hostCall
}

type PeerHost struct {
	GlobalContext *GlobalContext
}

func (h *PeerHost) Detach(ctx context.Context, pipeID, callback string) error {
	_, err := h.GlobalContext.call(ctx, &HostRequest{Operation: &HostRequest_Detach{Detach: &DetachPacketHook{PipeId: pipeID, Callback: callback}}})
	return err
}

func (g *GlobalContext) call(ctx context.Context, req *HostRequest) (*HostReply, error) {
	call := hostCall{req, make(chan *HostReply, 1)}
	select {
	case g.calls <- call:
	case <-g.done:
		return nil, errors.New("plugin host stream closed")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case reply := <-call.result:
		if reply.Error != "" {
			return nil, errors.New(reply.Error)
		}
		return reply, nil
	case <-g.done:
		return nil, errors.New("plugin host stream closed")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (g *GlobalContext) Save(ctx context.Context, key string, value []byte) error {
	_, err := g.call(ctx, &HostRequest{Operation: &HostRequest_Save{Save: &SharedValue{Key: key, Value: bytes.Clone(value)}}})
	return err
}

func (g *GlobalContext) Load(ctx context.Context, key string) ([]byte, bool, error) {
	reply, err := g.call(ctx, &HostRequest{Operation: &HostRequest_Load{Load: &SharedKey{Key: key}}})
	if err != nil {
		return nil, false, err
	}
	return reply.Value, reply.Found, nil
}

func (h *PeerHost) Publish(ctx context.Context, topic string, payload []byte) error {
	_, err := h.GlobalContext.call(ctx, &HostRequest{Operation: &HostRequest_Publish{Publish: &Publication{Topic: topic, Payload: bytes.Clone(payload)}}})
	return err
}

func (h *PeerHost) Send(ctx context.Context, id, topic string, payload []byte) error {
	_, err := h.GlobalContext.call(ctx, &HostRequest{Operation: &HostRequest_Send{Send: &Directed{InstanceId: id, Message: &Publication{Topic: topic, Payload: bytes.Clone(payload)}}}})
	return err
}

func (s *peerServer) Host(stream PluginV2_HostServer) error {
	if s.config.Peer.Start == nil {
		return status.Error(codes.Unimplemented, "no host stream")
	}
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	calls := make(chan hostCall)
	host := &PeerHost{GlobalContext: &GlobalContext{done: ctx.Done(), calls: calls}}
	started := make(chan error, 1)
	go func() {
		if err := s.config.Peer.Start(ctx, host); err != nil {
			started <- err
			return
		}
		_, err := host.GlobalContext.call(ctx, &HostRequest{Operation: &HostRequest_Ready{Ready: &Ack{}}})
		started <- err
	}()
	for {
		select {
		case err := <-started:
			if err != nil {
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		case call := <-calls:
			if err := stream.Send(call.request); err != nil {
				return err
			}
			reply, err := stream.Recv()
			if err != nil {
				return err
			}
			call.result <- reply
		}
	}
}
