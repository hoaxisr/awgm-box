package route

import (
	"context"
	"net"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

type closeTrackingConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeTrackingConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// hoaxisr/awgm-box#28: клиент завершил TCP-соединение hijack-dns — наша
// сторона обязана его закрыть, иначе дескриптор висит до перезапуска.
func TestHijackDNSStreamClosesFinishedConn(t *testing.T) {
	client, server := net.Pipe()
	conn := &closeTrackingConn{Conn: server}
	client.Close()
	var router Router
	if err := router.hijackDNSStream(context.Background(), conn, adapter.InboundContext{}); err != nil {
		t.Fatal(err)
	}
	if !conn.closed.Load() {
		t.Fatal("завершённое соединение не закрыто")
	}
}
