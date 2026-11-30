//go:build linux && integration

package desync

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/sagernet/sing-box/common/tlsspoof"
	"github.com/sagernet/sing-box/option"
)

// Запуск без root: unshare -rn sh -c 'ip link set lo up && <тест>.test'.
type loopSegment struct {
	seq     uint32
	flags   byte
	payload []byte
}

// sniffLoopback слушает lo без tcpdump; каждый кадр виден один раз (входящим).
func sniffLoopback(t *testing.T, port uint16) func() []loopSegment {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("CAP_NET_RAW/CAP_NET_ADMIN required")
	}
	proto := uint16(unix.ETH_P_ALL<<8 | unix.ETH_P_ALL>>8)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK, int(proto))
	if err != nil {
		t.Skip("AF_PACKET: ", err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: proto, Ifindex: lo.Index}); err != nil {
		t.Fatal(err)
	}
	return func() []loopSegment {
		var out []loopSegment
		buf := make([]byte, 70000)
		for {
			n, from, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				return out
			}
			if ll, ok := from.(*unix.SockaddrLinklayer); !ok || ll.Pkttype != unix.PACKET_HOST || n < 54 {
				continue
			}
			ip := buf[14:n]
			if ip[0]>>4 != 4 || ip[9] != unix.IPPROTO_TCP {
				continue
			}
			tcp := ip[int(ip[0]&15)*4 : binary.BigEndian.Uint16(ip[2:])]
			if binary.BigEndian.Uint16(tcp[2:]) != port {
				continue
			}
			out = append(out, loopSegment{binary.BigEndian.Uint32(tcp[4:]), tcp[13], bytes.Clone(tcp[int(tcp[12]>>4)*4:])})
		}
	}
}

// echoServer принимает одно соединение и отдаёт всё прочитанное.
func echoServer(t *testing.T, size int) (string, uint16, chan []byte) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	got := make(chan []byte, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		b := make([]byte, size)
		n, _ := io.ReadFull(c, b)
		_, _ = c.Write([]byte("done"))
		got <- b[:n]
		_, _ = io.Copy(io.Discard, c)
	}()
	return l.Addr().String(), uint16(l.Addr().(*net.TCPAddr).Port), got
}

func expectStream(t *testing.T, got chan []byte, want []byte) {
	t.Helper()
	select {
	case b := <-got:
		if !bytes.Equal(b, want) {
			t.Fatalf("server got %d bytes of %d, equal=false", len(b), len(want))
		}
	case <-time.After(11 * time.Second):
		t.Fatal("server stream timeout")
	}
}

// Разрез не имеет смысла, если следом ядро отдаёт тот же ClientHello целиком.
func TestLinuxKernelDoesNotRepeatRawSegments(t *testing.T) {
	hello := testHello(t, "www.example.com")
	for name, o := range map[string]option.DesyncOptions{
		"disorder":       {Mode: "disorder", SplitPos: "1,midsld"},
		"multi_disorder": {Mode: "multi_disorder", SplitPos: "host+1,midsld,endhost-1", SeqOvl: 3},
		"fake_split":     {Preset: "fake_split"},
		"zapret-1":       {Preset: "zapret-1"},
		"zapret-21":      {Preset: "zapret-21"},
	} {
		t.Run(name, func(t *testing.T) {
			o, err := option.NormalizeDesyncOptions(o)
			if err != nil {
				t.Fatal(err)
			}
			address, port, got := echoServer(t, len(hello))
			packets := sniffLoopback(t, port)
			hook, err := SocketControl(o)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := (&net.Dialer{Control: hook, Timeout: time.Second}).DialContext(context.Background(), "tcp4", address)
			if err != nil {
				t.Fatal(err)
			}
			_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
			c, err := NewConn(context.Background(), raw, o)
			if err != nil {
				raw.Close()
				t.Fatal(err)
			}
			defer c.Close()
			if _, err = c.Write(hello); err != nil {
				t.Fatal(err)
			}
			expectStream(t, got, hello)
			reply := make([]byte, 4)
			if _, err = io.ReadFull(c, reply); err != nil || string(reply) != "done" {
				t.Fatalf("reply %q %v", reply, err)
			}
			// Каждый байт потока на проводе настоящим — один раз.
			segments := packets()
			var start uint32
			for _, s := range segments {
				if s.flags&0x02 != 0 {
					start = s.seq + 1
				}
			}
			copies := make([]int, len(hello))
			for _, s := range segments {
				for k := range s.payload {
					off := int(int32(s.seq-start)) + k
					// Настоящий сегмент — совпадающий с потоком хвост (перед ним
					// может быть узор seqovl); у подделки так не выходит.
					if off < 0 || off+len(s.payload)-k > len(hello) || !bytes.Equal(s.payload[k:], hello[off:off+len(s.payload)-k]) {
						continue
					}
					if k == 0 || len(s.payload)-k >= 16 {
						for i := off; i < off+len(s.payload)-k; i++ {
							copies[i]++
						}
					}
					break
				}
			}
			want := 1
			if name == "multi_disorder" {
				want = 2 // seqovl повторяет 3 байта внутри самих raw-сегментов
			}
			for off, n := range copies {
				if n < 1 || n > want {
					t.Fatalf("byte %d went on the wire %d times", off, n)
				}
			}
		})
	}
}

// Потерянный raw-сегмент досылает само ядро: данные стоят в его очереди.
func TestLinuxQueuedBytesAreRetransmitted(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("CAP_NET_ADMIN required")
	}
	data := bytes.Repeat([]byte("lost raw segment "), 40)
	address, _, got := echoServer(t, len(data))
	raw, err := net.DialTimeout("tcp4", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	session, err := tlsspoof.NewDesyncSession(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	n, err := session.Queue(data)
	if err != nil || n != len(data) {
		t.Fatalf("queued %d %v", n, err)
	}
	expectStream(t, got, data)
}

// Не всё поместилось в очередь — остаток уходит обычной записью без разрыва.
func TestLinuxPartialQueueKeepsStream(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("CAP_NET_ADMIN required")
	}
	data := make([]byte, 1<<20)
	for i := range data {
		data[i] = byte(i*7 + i>>9)
	}
	address, _, got := echoServer(t, len(data))
	raw, err := net.DialTimeout("tcp4", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.(*net.TCPConn).SetWriteBuffer(8 << 10)
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	session, err := tlsspoof.NewDesyncSession(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	n, err := session.Queue(data)
	if err != nil || n <= 0 || n >= len(data) {
		t.Fatalf("expected a partial queue, got %d %v", n, err)
	}
	if err = writeAll(raw, data[n:]); err != nil {
		t.Fatal(err)
	}
	expectStream(t, got, data)
}
