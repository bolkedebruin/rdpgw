package protocol

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tunnelCreate builds a tunnel create request with the given optional fields.
func tunnelCreate(caps uint32, fields uint16, reauth uint64, cookie string) []byte {
	buf := new(bytes.Buffer)
	binary.Write(buf, binary.LittleEndian, caps)
	binary.Write(buf, binary.LittleEndian, fields)
	binary.Write(buf, binary.LittleEndian, uint16(0)) // reserved
	if fields&HTTP_TUNNEL_PACKET_FIELD_REAUTH != 0 {
		binary.Write(buf, binary.LittleEndian, reauth)
	}
	if fields&HTTP_TUNNEL_PACKET_FIELD_PAA_COOKIE != 0 {
		c := EncodeUTF16(cookie)
		binary.Write(buf, binary.LittleEndian, uint16(len(c)))
		buf.Write(c)
	}
	return buf.Bytes()
}

// The optional fields of a tunnel create request are the reauthentication
// context and then the PAA cookie, each present when its flag is set
// (MS-TSGU 2.2.10.19).
func TestTunnelRequestOptionalFields(t *testing.T) {
	cases := map[string]struct {
		fields uint16
		want   string
	}{
		"none":            {fields: 0, want: ""},
		"cookie":          {fields: HTTP_TUNNEL_PACKET_FIELD_PAA_COOKIE, want: "token"},
		"reauth":          {fields: HTTP_TUNNEL_PACKET_FIELD_REAUTH, want: ""},
		"reauth + cookie": {fields: HTTP_TUNNEL_PACKET_FIELD_REAUTH | HTTP_TUNNEL_PACKET_FIELD_PAA_COOKIE, want: "token"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := NewProcessor(&Gateway{}, &Tunnel{})
			caps, cookie := h.tunnelRequest(tunnelCreate(HTTP_CAPABILITY_IDLE_TIMEOUT, c.fields, 0x0102030405060708, "token"))
			assert.Equal(t, uint32(HTTP_CAPABILITY_IDLE_TIMEOUT), caps)
			assert.Equal(t, c.want, cookie)
		})
	}
}

// The tunnel response carries the capabilities that both the client and the
// gateway support.
func TestTunnelResponseCaps(t *testing.T) {
	all := uint32(HTTP_CAPABILITY_TYPE_QUAR_SOH | HTTP_CAPABILITY_IDLE_TIMEOUT |
		HTTP_CAPABILITY_MESSAGING_CONSENT_SIGN | HTTP_CAPABILITY_MESSAGING_SERVICE_MSG |
		HTTP_CAPABILITY_REAUTH | HTTP_CAPABILITY_UDP_TRANSPORT)
	cases := map[string]struct {
		client, want uint32
	}{
		"no caps":           {client: 0, want: 0},
		"idle timeout":      {client: HTTP_CAPABILITY_IDLE_TIMEOUT, want: HTTP_CAPABILITY_IDLE_TIMEOUT},
		"all caps":          {client: all, want: HTTP_CAPABILITY_IDLE_TIMEOUT},
		"without idle caps": {client: all &^ HTTP_CAPABILITY_IDLE_TIMEOUT, want: 0},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := NewProcessor(&Gateway{}, &Tunnel{})
			_, _, pkt, err := verifyPacketHeader(h.tunnelResponse(ERROR_SUCCESS, c.client), PKT_TYPE_TUNNEL_RESPONSE, TunnelCreateResponseLen)
			require.NoError(t, err)
			_, caps, err := (&ClientConfig{}).tunnelResponse(pkt)
			require.NoError(t, err)
			assert.Equal(t, c.want, caps)
		})
	}
}

// writeRecorder is a transport that records the packets written to it.
type writeRecorder struct {
	*transportMock
	written [][]byte
}

func (w *writeRecorder) WritePacket(b []byte) (int, error) {
	w.written = append(w.written, append([]byte(nil), b...))
	return len(b), nil
}

// When the gateway cannot connect to the RDP host, the channel response
// carries E_PROXY_TS_CONNECTFAILED (MS-TSGU 2.2.6.1).
func TestChannelCreateConnectFailed(t *testing.T) {
	p := newPacketMock()
	p.addBytes((&ClientConfig{Server: "rdp.example", Port: 3389}).channelRequest())
	in := newTransportMock()
	in.addPacket(p)
	out := &writeRecorder{transportMock: newTransportMock()}

	gw := &Gateway{Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, errors.New("connection refused")
	}}
	h := NewProcessor(gw, &Tunnel{transportIn: in, transportOut: out})
	h.state = SERVER_STATE_TUNNEL_AUTHORIZE

	assert.Error(t, h.Process(context.Background()))
	require.Len(t, out.written, 1)
	_, _, pkt, err := verifyPacketHeader(out.written[0], PKT_TYPE_CHANNEL_RESPONSE, ChannelResponseLen)
	require.NoError(t, err)
	assert.Equal(t, uint32(E_PROXY_TS_CONNECTFAILED), binary.LittleEndian.Uint32(pkt[:4]))
}
