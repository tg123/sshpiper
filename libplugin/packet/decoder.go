// Package packet optionally associates raw post-auth SSH messages with channels.
// Use a Decoder per pipe and feed it packets from both directions in order.
package packet

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/tg123/sshpiper/libplugin"
)

type Channel struct {
	Kind string
	// IDs are indexed by the peer that allocated them: 0 downstream, 1 upstream.
	IDs       [2]uint32
	ignored   bool
	confirmed bool
	closed    [2]bool
}

// Ignore suppresses subsequent decoded events for just this channel. Its
// close handshake and any later reuse of its IDs are still tracked.
func (c *Channel) Ignore() { c.ignored = true }

type Event struct {
	Channel *Channel
	Type    byte
	Request string
	Data    []byte // channel data, or type-specific fields after a channel request
}

type Decoder struct{ ids [2]map[uint32]*Channel }

type fields []byte

func (b *fields) uint() (uint32, error) {
	if len(*b) < 4 {
		return 0, errors.New("short SSH integer")
	}
	v := binary.BigEndian.Uint32(*b)
	*b = (*b)[4:]
	return v, nil
}

func (b *fields) str() ([]byte, error) {
	n, err := b.uint()
	if err != nil || uint64(n) > uint64(len(*b)) {
		return nil, errors.New("short SSH string")
	}
	v := (*b)[:n]
	*b = (*b)[n:]
	return v, nil
}

// Decode returns nil for unrelated or locally ignored messages. Discard the
// decoder on a capture gap; old channel IDs no longer have a reliable meaning.
func (d *Decoder) Decode(p *libplugin.PacketSample) (*Event, error) {
	origin := int(p.GetDirection())
	if origin < 0 || origin > 1 || len(p.GetPayload()) == 0 {
		return nil, errors.New("invalid packet envelope")
	}
	if d.ids[0] == nil {
		d.ids = [2]map[uint32]*Channel{{}, {}}
	}
	b := fields(p.Payload[1:])
	ev := &Event{Type: p.Payload[0]}
	if ev.Type == 90 {
		kind, err := b.str()
		if err != nil {
			return nil, err
		}
		id, err := b.uint()
		if err != nil {
			return nil, err
		}
		if d.ids[origin][id] != nil || len(d.ids[origin]) >= 65536 {
			return nil, fmt.Errorf("duplicate or excessive channel ID %d", id)
		}
		c := &Channel{Kind: string(kind)}
		c.IDs[origin] = id
		d.ids[origin][id] = c
		ev.Channel = c
		return ev, nil
	}
	if ev.Type < 91 || ev.Type > 100 {
		return nil, nil
	}
	id, err := b.uint()
	if err != nil {
		return nil, err
	}
	c := d.ids[1-origin][id]
	if c == nil {
		return nil, nil
	}
	ev.Channel = c
	if !c.confirmed && ev.Type != 91 && ev.Type != 92 {
		return nil, errors.New("message on unconfirmed SSH channel")
	}
	switch ev.Type {
	case 91:
		sender, err := b.uint()
		if err != nil {
			return nil, err
		}
		if c.confirmed || d.ids[origin][sender] != nil || len(d.ids[origin]) >= 65536 {
			return nil, errors.New("duplicate or excessive channel confirmation")
		}
		c.confirmed = true
		c.IDs[origin] = sender
		d.ids[origin][sender] = c
	case 92:
		if c.confirmed {
			return nil, errors.New("open failure on confirmed SSH channel")
		}
		delete(d.ids[1-origin], id)
	case 97:
		c.closed[origin] = true
		if c.closed[1-origin] {
			for side := range 2 {
				delete(d.ids[side], c.IDs[side])
			}
		}
	case 94, 95:
		if ev.Type == 95 {
			if _, err := b.uint(); err != nil {
				return nil, err
			}
		}
		ev.Data, err = b.str()
		if err != nil {
			return nil, err
		}
	case 98:
		kind, err := b.str()
		if err != nil {
			return nil, err
		}
		if len(b) == 0 {
			return nil, errors.New("missing want-reply field")
		}
		ev.Request = string(kind)
		ev.Data = b[1:]
	}
	if c.ignored {
		return nil, nil
	}
	return ev, nil
}
