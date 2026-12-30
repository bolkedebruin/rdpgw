package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"syscall"

	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/transport"
)

const (
	headerLen       = 8
	maxFragmentSize = 65536
)

type RedirectFlags struct {
	Clipboard  bool
	Port       bool
	Drive      bool
	Printer    bool
	Pnp        bool
	DisableAll bool
	EnableAll  bool
}

func handleMsgFrame(packet *packetReader) *message {
	pt, sz, msg, err := readHeader(packet.getPtr())
	if err == nil {
		packet.incrementPtr(int(sz))
		return &message{packetType: int(pt), length: int(sz), msg: msg, err: nil}
	}

	buf := make([]byte, maxFragmentSize)
	index := 0
	for {
		// keep parsing thfragment
		if len(packet.getPtr()) > len(buf[index:]) {
			return &message{packetType: int(pt), length: int(sz), msg: msg, err: fmt.Errorf("fragment exceeded max fragment size")}
		}
		index += copy(buf[index:], packet.getPtr())
		// Get a new frame
		err := packet.read()
		if err != nil {
			// Failed to make a msg
			return &message{packetType: int(pt), length: int(sz), msg: msg, err: err}
		}
		pt, sz, msg, err = readHeader(append(buf[:index], packet.getPtr()...))
		if err == nil {
			// the increment is based upon how much of the data we have used
			// in this packet. The index tells us how much is in the previous frame(s),
			// So we remove that from the size of the message.
			packet.incrementPtr(int(sz) - index)
			return &message{packetType: int(pt), length: int(sz), msg: msg, err: nil}
		}
	}
}

// readMessage parses and defragments a packet from a Transport. It returns
// at most the bytes that have been reported by the packet.
func readMessage(in transport.Transport) ([]*message, error) {
	messages := make([]*message, 0)

	packet := newTransportPacket(in)
	err := packet.read()
	if err != nil {
		return messages, err
	}

	var message *message
	for packet.hasMoreData() {
		message = handleMsgFrame(packet)
		messages = append(messages, message)
		// After an error the read position is not reliable: the rest of
		// the packet cannot be parsed, and the caller ends the tunnel.
		if message.err != nil {
			break
		}
	}
	return messages, nil
}

// createPacket wraps the data into the protocol packet
func createPacket(pktType uint16, data []byte) (packet []byte) {
	size := len(data) + 8
	buf := new(bytes.Buffer)

	binary.Write(buf, binary.LittleEndian, uint16(pktType))
	binary.Write(buf, binary.LittleEndian, uint16(0)) // reserved
	binary.Write(buf, binary.LittleEndian, uint32(size))
	buf.Write(data)

	return buf.Bytes()
}

// readHeader parses a packet and verifies its reported size. The wire
// layout is [type:2][reserved:2][size:4][body...] where size counts the
// 8-byte header plus the body. handleMsgFrame caps the reassembled body
// at maxFragmentSize, so any size outside [headerLen, headerLen+maxFragmentSize]
// is invalid and rejected before slicing.
func readHeader(data []byte) (packetType uint16, size uint32, packet []byte, err error) {
	if len(data) < headerLen {
		return 0, 0, nil, errors.New("header too short, fragment likely")
	}
	r := bytes.NewReader(data)
	binary.Read(r, binary.LittleEndian, &packetType)
	r.Seek(4, io.SeekStart)
	binary.Read(r, binary.LittleEndian, &size)
	if size < headerLen || size-headerLen > maxFragmentSize {
		return packetType, size, nil, fmt.Errorf("invalid declared size %d", size)
	}
	if len(data) < int(size) {
		return packetType, size, data[headerLen:], errors.New("data incomplete, fragment received")
	}
	return packetType, size, data[headerLen:size], nil
}

// forwards data from a Connection to Transport and wraps it in the rdpgw protocol
func forward(in net.Conn, tunnel *Tunnel) {
	// closes the server connection when the server side fails; Process also
	// closes it when the channel ends, so a second Close here is expected
	defer in.Close()

	b1 := new(bytes.Buffer)
	buf := make([]byte, 4086)

	for {
		n, err := in.Read(buf)
		if err != nil {
			log.Printf("Error reading from local conn %s", err)
			break
		}
		binary.Write(b1, binary.LittleEndian, uint16(n))
		b1.Write(buf[:n])
		tunnel.Write(createPacket(PKT_TYPE_DATA, b1.Bytes()))
		b1.Reset()
	}
}

// receive unwraps a data packet from the gateway client and writes its data to
// the remote desktop server. The packet is a 2-byte length and then the data.
// A packet with less data than its length is an error.
func receive(data []byte, out net.Conn) error {
	if len(data) < 2 {
		return fmt.Errorf("data packet of %d bytes has no length", len(data))
	}
	cblen := int(binary.LittleEndian.Uint16(data))
	if len(data)-2 < cblen {
		return fmt.Errorf("data packet declares %d bytes but holds %d", cblen, len(data)-2)
	}
	_, err := out.Write(data[2 : 2+cblen])
	return err
}

// wrapSyscallError takes an error and a syscall name. If the error is
// a syscall.Errno, it wraps it in a os.SyscallError using the syscall name.
func wrapSyscallError(name string, err error) error {
	if _, ok := err.(syscall.Errno); ok {
		err = os.NewSyscallError(name, err)
	}
	return err
}
