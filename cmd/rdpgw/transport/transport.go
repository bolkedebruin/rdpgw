package transport

import "time"

type Transport interface {
	ReadPacket() (n int, p []byte, err error)
	WritePacket(b []byte) (n int, err error)
	Close() error
}

// ReadDeadliner is implemented by transports whose reads can be limited in
// time. A read that passes the deadline fails. A zero time removes the
// deadline.
type ReadDeadliner interface {
	SetReadDeadline(t time.Time) error
}
