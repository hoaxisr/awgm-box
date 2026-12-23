package encryption

import (
	"net"
	"testing"
	"time"

	N "github.com/sagernet/sing/common/network"
)

// Извещение о закрытии приходит от сокета, а не сразу: иначе relay оборвёт
// загрузку, как только сервер закончит ответ.
func TestNotifyCloseFollowsSocket(t *testing.T) {
	for name, wrap := range map[string]func(net.Conn) net.Conn{
		"common": func(conn net.Conn) net.Conn { return NewCommonConn(conn, false) },
		"xor":    func(conn net.Conn) net.Conn { return NewCommonConn(NewXorConn(conn, nil, nil, 0, 0), false) },
	} {
		t.Run(name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			socket, err := net.Dial("tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			closed := make(chan struct{})
			N.NotifyClose(wrap(socket), func() { close(closed) })
			select {
			case <-closed:
				t.Fatal("извещение пришло при живом сокете")
			default:
			}
			socket.Close()
			select {
			case <-closed:
			case <-time.After(10 * time.Second):
				t.Fatal("закрытие сокета не замечено")
			}
		})
	}
}
