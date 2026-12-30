package protocol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"testing"
	"time"

	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// connRecorder is a net.Conn that records what is written to it.
type connRecorder struct {
	net.Conn
	written bytes.Buffer
}

func (c *connRecorder) Write(b []byte) (int, error) {
	return c.written.Write(b)
}

func dataPacket(cblen uint16, data []byte) []byte {
	return append(binary.LittleEndian.AppendUint16(nil, cblen), data...)
}

func TestReceive(t *testing.T) {
	cases := map[string]struct {
		packet  []byte
		want    []byte
		wantErr bool
	}{
		"no length":         {packet: []byte{1}, wantErr: true},
		"less than length":  {packet: dataPacket(5, []byte("abc")), wantErr: true},
		"length":            {packet: dataPacket(3, []byte("abc")), want: []byte("abc")},
		"more than length":  {packet: dataPacket(2, []byte("abc")), want: []byte("ab")},
		"empty with length": {packet: dataPacket(0, nil), want: []byte{}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			out := &connRecorder{}
			err := receive(c.packet, out)
			if c.wantErr {
				assert.Error(t, err)
				assert.Zero(t, out.written.Len(), "nothing is sent to the RDP host")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, string(c.want), out.written.String())
		})
	}
}

// legacyPipe returns a legacy transport on one end of a pipe and the other end.
func legacyPipe(t *testing.T) (*transport.LegacyPKT, net.Conn) {
	server, client := net.Pipe()
	t.Cleanup(func() { server.Close(); client.Close() })
	return &transport.LegacyPKT{
		Conn:          server,
		ChunkedReader: httputil.NewChunkedReader(bufio.NewReader(server)),
		Writer:        bufio.NewWriter(server),
	}, client
}

// A client that connects and sends nothing is disconnected.
func TestHandshakeTimeout(t *testing.T) {
	in, _ := legacyPipe(t)
	gw := &Gateway{handshakeTimeout: 50 * time.Millisecond}
	h := NewProcessor(gw, &Tunnel{transportIn: in, transportOut: in})

	done := make(chan error, 1)
	go func() { done <- h.Process(context.Background()) }()
	select {
	case err := <-done:
		assert.Error(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("Process still waits for a client that sends nothing")
	}
}

// deadlineRecorder is a transport that records the read deadlines set on it.
type deadlineRecorder struct {
	*writeRecorder
	deadlines []time.Time
}

func (d *deadlineRecorder) SetReadDeadline(t time.Time) error {
	d.deadlines = append(d.deadlines, t)
	return nil
}

// After the channel is open, the tunnel waits for the client without a limit.
func TestHandshakeTimeoutEndsAtChannelCreate(t *testing.T) {
	p := newPacketMock()
	p.addBytes((&ClientConfig{Server: "rdp.example", Port: 3389}).channelRequest())
	in := &deadlineRecorder{writeRecorder: &writeRecorder{transportMock: newTransportMock()}}
	in.addPacket(p)

	gw := &Gateway{Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		server, client := net.Pipe()
		t.Cleanup(func() { server.Close(); client.Close() })
		return server, nil
	}}
	h := NewProcessor(gw, &Tunnel{transportIn: in, transportOut: in})
	h.state = SERVER_STATE_TUNNEL_AUTHORIZE
	h.Process(context.Background())

	require.Len(t, in.deadlines, 2)
	assert.False(t, in.deadlines[0].IsZero(), "a deadline is set before the handshake")
	assert.True(t, in.deadlines[1].IsZero(), "the deadline is removed after channel create")
}

// legacyRequest opens a connection to srv and sends a legacy request without
// a body.
func legacyRequest(t *testing.T, srv string, method, connId string) (net.Conn, *bufio.Reader) {
	t.Helper()
	addr := strings.TrimPrefix(srv, "http://")
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))

	req := method + " /remoteDesktopGateway/ HTTP/1.1\r\n" +
		"Host: " + addr + "\r\n" +
		"Rdg-Connection-Id: " + connId + "\r\n" +
		"\r\n"
	_, err = conn.Write([]byte(req))
	require.NoError(t, err)
	return conn, bufio.NewReader(conn)
}

// readStatus reads the status line and headers of a legacy response.
func readStatus(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	status, err := br.ReadString('\n')
	require.NoError(t, err)
	for {
		line, err := br.ReadString('\n')
		require.NoError(t, err)
		if line == "\r\n" {
			return strings.TrimSpace(status)
		}
	}
}

// waitClosed reports whether the server closes the connection.
func waitClosed(br *bufio.Reader) bool {
	_, err := io.Copy(io.Discard, br)
	return err == nil
}

// An RDG_OUT_DATA connection without a matching RDG_IN_DATA is closed.
func TestLegacyOutClosedWithoutIn(t *testing.T) {
	srv := newGatewayTestServer(t, &Gateway{handshakeTimeout: 50 * time.Millisecond})
	defer srv.Close()

	_, out := legacyRequest(t, srv.URL, MethodRDGOUT, "{out-without-in}")
	assert.Equal(t, "HTTP/1.1 200 OK", readStatus(t, out))
	assert.True(t, waitClosed(out), "the gateway keeps RDG_OUT_DATA open without RDG_IN_DATA")
}

// The RDG_OUT_DATA connection is closed when its RDG_IN_DATA request ends.
func TestLegacyOutClosedAfterIn(t *testing.T) {
	// The test identity has no user name, so the two requests match on the
	// client ip, which needs token auth.
	srv := newGatewayTestServer(t, &Gateway{TokenAuth: true, handshakeTimeout: time.Minute})
	defer srv.Close()

	_, out := legacyRequest(t, srv.URL, MethodRDGOUT, "{out-after-in}")
	assert.Equal(t, "HTTP/1.1 200 OK", readStatus(t, out))

	inConn, in := legacyRequest(t, srv.URL, MethodRDGIN, "{out-after-in}")
	assert.Equal(t, "HTTP/1.1 200 OK", readStatus(t, in))
	inConn.Write([]byte("initial data"))
	inConn.Close()

	assert.True(t, waitClosed(out), "the gateway keeps RDG_OUT_DATA open after RDG_IN_DATA ended")
}

// RDG_IN_DATA before RDG_OUT_DATA is refused, since the tunnel has no way to
// answer the client.
func TestLegacyInWithoutOut(t *testing.T) {
	srv := newGatewayTestServer(t, &Gateway{})
	defer srv.Close()

	_, in := legacyRequest(t, srv.URL, MethodRDGIN, "{in-without-out}")
	resp, err := http.ReadResponse(in, nil)
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}
