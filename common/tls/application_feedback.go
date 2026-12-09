package tls

import (
	"errors"
	"io"
	"net"

	"github.com/sagernet/sing/common"
	N "github.com/sagernet/sing/common/network"
)

// Only an owned TLS client can distinguish application data from encrypted
// handshake messages and session tickets on its underlying transport.
type applicationDataObserver interface {
	ClaimTLSApplicationData() bool
	ReportTLSApplicationData(readBytes, writeBytes int64)
}

func withApplicationFeedback(conn net.Conn, tlsConn Conn) Conn {
	observer, ok := common.Cast[applicationDataObserver](conn)
	if !ok || !observer.ClaimTLSApplicationData() {
		return tlsConn
	}
	return &applicationFeedbackConn{Conn: tlsConn, observer: observer}
}

type applicationFeedbackConn struct {
	Conn
	observer applicationDataObserver
}

func (c *applicationFeedbackConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && (err == nil || errors.Is(err, io.EOF)) {
		c.observer.ReportTLSApplicationData(int64(n), 0)
	}
	return n, err
}

func (c *applicationFeedbackConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && n == len(p) && err == nil {
		c.observer.ReportTLSApplicationData(0, int64(n))
	}
	return n, err
}

// Carry feedback through the copy loop's read waiter and zero-copy paths.
func (c *applicationFeedbackConn) UnwrapReader() (io.Reader, []N.CountFunc) {
	return c.Conn, []N.CountFunc{func(n int64) { c.observer.ReportTLSApplicationData(n, 0) }}
}

func (c *applicationFeedbackConn) UnwrapWriter() (io.Writer, []N.CountFunc) {
	return c.Conn, []N.CountFunc{func(n int64) { c.observer.ReportTLSApplicationData(0, n) }}
}

func (c *applicationFeedbackConn) Upstream() any           { return c.Conn }
func (c *applicationFeedbackConn) ReaderReplaceable() bool { return true }
func (c *applicationFeedbackConn) WriterReplaceable() bool { return true }
