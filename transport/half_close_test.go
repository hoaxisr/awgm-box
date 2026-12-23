package transport_test

import (
	"bytes"
	"context"
	stdTLS "crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/trusttunnel"
	"github.com/sagernet/sing-box/transport/v2raygrpclite"
	"github.com/sagernet/sing-box/transport/v2rayhttp"
	xhttp "github.com/sagernet/sing-box/transport/v2rayxhttp"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const halfCloseUpload = 1 << 20

// halfCloseServer отвечает и завершает ответ сразу, а загрузку принимает до
// конца. Штатный http2.Server так не умеет: выход из обработчика рвёт поток.
type halfCloseServer struct {
	uploaded atomic.Int64
}

func (s *halfCloseServer) serve(conn net.Conn) {
	defer conn.Close()
	if _, err := io.ReadFull(conn, make([]byte, len(http2.ClientPreface))); err != nil {
		return
	}
	framer := http2.NewFramer(conn, conn)
	framer.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	framer.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 24})
	framer.WriteWindowUpdate(0, 1<<24)
	packets := make(map[uint32]bool)
	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			return
		}
		switch frame := frame.(type) {
		case *http2.SettingsFrame:
			if !frame.IsAck() {
				framer.WriteSettingsAck()
			}
		case *http2.MetaHeadersFrame:
			path := frame.PseudoValue("path")
			if strings.HasPrefix(path, "/packet") && frame.PseudoValue("method") != http.MethodGet {
				packets[frame.StreamID] = true
				continue
			}
			s.answer(framer, frame.StreamID, false)
			if strings.HasPrefix(path, "/up") && frame.PseudoValue("method") != http.MethodGet {
				continue
			}
			payload := []byte("ok")
			if strings.HasPrefix(path, "/grpc") {
				payload = []byte{0, 0, 0, 0, 4, 0x0a, 2, 'o', 'k'}
			}
			framer.WriteData(frame.StreamID, true, payload)
		case *http2.DataFrame:
			s.uploaded.Add(int64(len(frame.Data())))
			if frame.StreamEnded() && packets[frame.StreamID] {
				s.answer(framer, frame.StreamID, true)
			}
		}
	}
}

func (s *halfCloseServer) answer(framer *http2.Framer, streamID uint32, end bool) {
	var block bytes.Buffer
	hpack.NewEncoder(&block).WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
	framer.WriteHeaders(http2.HeadersFrameParam{StreamID: streamID, BlockFragment: block.Bytes(), EndHeaders: true, EndStream: end})
}

// Сервер закончил ответ раньше загрузки: relay обязан дослать её целиком.
func TestUploadSurvivesFinishedResponse(t *testing.T) {
	certificates := httptest.NewTLSServer(nil)
	defer certificates.Close()
	xhttpClient := func(mode, path string) func(context.Context, M.Socksaddr, tls.Config) (func(context.Context) (net.Conn, error), error) {
		return func(ctx context.Context, server M.Socksaddr, tlsConfig tls.Config) (func(context.Context) (net.Conn, error), error) {
			client, err := xhttp.NewClient(ctx, log.StdLogger(), N.SystemDialer, server, option.V2RayXHTTPOptions{
				Mode:                  mode,
				V2RayXHTTPBaseOptions: option.V2RayXHTTPBaseOptions{Path: path, Host: "example.com"},
			}, tlsConfig)
			if err != nil {
				return nil, err
			}
			return client.DialContext, nil
		}
	}
	for _, test := range []struct {
		name   string
		client func(context.Context, M.Socksaddr, tls.Config) (func(context.Context) (net.Conn, error), error)
	}{
		{"xhttp stream-one", xhttpClient("stream-one", "/one")},
		{"xhttp stream-up", xhttpClient("stream-up", "/up")},
		{"xhttp packet-up", xhttpClient("packet-up", "/packet")},
		{"http", func(ctx context.Context, server M.Socksaddr, tlsConfig tls.Config) (func(context.Context) (net.Conn, error), error) {
			client, err := v2rayhttp.NewClient(ctx, N.SystemDialer, server, option.V2RayHTTPOptions{Path: "/one"}, tlsConfig)
			if err != nil {
				return nil, err
			}
			return client.DialContext, nil
		}},
		{"grpc", func(ctx context.Context, server M.Socksaddr, tlsConfig tls.Config) (func(context.Context) (net.Conn, error), error) {
			return v2raygrpclite.NewClient(ctx, N.SystemDialer, server, option.V2RayGRPCOptions{ServiceName: "grpc"}, tlsConfig).DialContext, nil
		}},
		{"trusttunnel", func(ctx context.Context, server M.Socksaddr, tlsConfig tls.Config) (func(context.Context) (net.Conn, error), error) {
			client, err := trusttunnel.NewClient(trusttunnel.ClientOptions{Ctx: ctx, Detour: N.SystemDialer, Server: server, TLSConfig: tlsConfig})
			if err != nil {
				return nil, err
			}
			return func(ctx context.Context) (net.Conn, error) {
				return client.Dial(ctx, M.ParseSocksaddr("example.com:80"))
			}, nil
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			listener, err := stdTLS.Listen("tcp", "127.0.0.1:0", &stdTLS.Config{
				Certificates: certificates.TLS.Certificates, NextProtos: []string{http2.NextProtoTLS},
			})
			require.NoError(t, err)
			defer listener.Close()
			server := new(halfCloseServer)
			go func() {
				for {
					conn, err := listener.Accept()
					if err != nil {
						return
					}
					go server.serve(conn)
				}
			}()
			tlsConfig, err := tls.NewClient(ctx, log.StdLogger(), "example.com", option.OutboundTLSOptions{
				Enabled: true, ServerName: "example.com", Insecure: true, ALPN: []string{http2.NextProtoTLS},
			})
			require.NoError(t, err)
			dial, err := test.client(ctx, M.SocksaddrFromNet(listener.Addr()), tlsConfig)
			require.NoError(t, err)
			remote, err := dial(ctx)
			require.NoError(t, err)

			local, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer local.Close()
			application, err := net.Dial("tcp", local.Addr().String())
			require.NoError(t, err)
			defer application.Close()
			accepted, err := local.Accept()
			require.NoError(t, err)
			relayed := make(chan error, 1)
			go func() { relayed <- bufio.CopyConn(ctx, accepted, remote) }()

			_, err = application.Write([]byte("hello"))
			require.NoError(t, err)
			response, err := io.ReadAll(application)
			require.NoError(t, err)
			require.Equal(t, "ok", string(response))
			_, err = application.Write(make([]byte, halfCloseUpload))
			require.NoError(t, err)
			require.Eventually(t, func() bool {
				return server.uploaded.Load() >= halfCloseUpload
			}, 10*time.Second, 10*time.Millisecond, "сервер не получил загрузку целиком")
			application.Close()
			select {
			case <-relayed:
			case <-ctx.Done():
				t.Fatal("соединение не закрылось вслед за клиентом")
			}
		})
	}
}
