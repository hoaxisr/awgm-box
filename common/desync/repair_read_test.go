package desync

import (
	"net"
	"os"
	"syscall"
	"testing"
)

type epermOnce struct {
	net.Conn
	calls int
	err   error
}

func (c *epermOnce) Read(p []byte) (int, error) {
	if c.calls++; c.calls == 1 {
		return 0, c.err
	}
	return copy(p, "ok"), nil
}

// Чтение, попавшее в окно TCP_REPAIR, ядро 4.9 отвергает EPERM — это не отказ
// соединения.
func TestReadRetriesAfterRepairWindow(t *testing.T) {
	eperm := &net.OpError{Op: "read", Err: os.NewSyscallError("recvmsg", syscall.EPERM)}
	conn := &epermOnce{err: eperm}
	c := &Conn{Conn: conn}
	p := make([]byte, 8)
	if n, err := c.Read(p); err != nil || string(p[:n]) != "ok" {
		t.Fatalf("n=%d err=%v", n, err)
	}
	reset := &epermOnce{err: syscall.ECONNRESET}
	if _, err := (&Conn{Conn: reset}).Read(p); err == nil || reset.calls != 1 {
		t.Fatalf("other errors must pass through: calls=%d err=%v", reset.calls, err)
	}
}
