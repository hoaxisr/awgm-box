package desync

import (
	"context"
	"net"
	"os"
	"syscall"
	"testing"

	"github.com/sagernet/sing-box/common/tlsspoof"
	N "github.com/sagernet/sing/common/network"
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

// Копирование берёт сокет напрямую (splice) только после первого обмена, и
// должно перепроверить это после первого чтения.
func TestRawConnAsksCopyToRecheckReader(t *testing.T) {
	pending := &Conn{raw: new(tlsspoof.DesyncSession)}
	if !N.NeedHandshakeForReadAny(pending) || pending.ReaderReplaceable() {
		t.Error("before the first flight reads go through Read and are rechecked")
	}
	done := &Conn{raw: new(tlsspoof.DesyncSession), finished: true, ctx: context.Background(), closed: make(chan struct{})}
	if N.NeedHandshakeForReadAny(done) || !done.ReaderReplaceable() {
		t.Error("after the first flight the socket is handed over")
	}
	plain := &Conn{}
	if N.NeedHandshakeForReadAny(plain) || !plain.ReaderReplaceable() {
		t.Error("without raw segments nothing changes")
	}
}
