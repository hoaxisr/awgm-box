//go:build go1.25 && badlinkname

package tls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/badtls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/bufio"
)

type feedbackTransport struct {
	net.Conn
	readBytes, writeBytes atomic.Int64
	claimed               atomic.Bool
}

func (c *feedbackTransport) ClaimTLSApplicationData() bool {
	return c.claimed.CompareAndSwap(false, true)
}

func (c *feedbackTransport) ReportTLSApplicationData(readBytes, writeBytes int64) {
	c.readBytes.Add(readBytes)
	c.writeBytes.Add(writeBytes)
}

func feedbackTestCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serveFeedbackBody reads "ping" and answers with body, then closes.
func serveFeedbackBody(t *testing.T, conn net.Conn, body []byte) chan error {
	t.Helper()
	certificate := feedbackTestCertificate(t)
	done := make(chan error, 1)
	go func() {
		defer conn.Close()
		server := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{certificate}})
		_, err := io.ReadFull(server, make([]byte, 4))
		if err == nil {
			_, err = server.Write(body)
		}
		if err == nil {
			err = server.Close()
		}
		done <- err
	}()
	return done
}

func TestTLSApplicationFeedbackSurvivesReadWaiter(t *testing.T) {
	serverSide, clientSide := net.Pipe()
	defer clientSide.Close()
	body := bytes.Repeat([]byte("x"), 40000)
	done := serveFeedbackBody(t, serverSide, body)
	transport := &feedbackTransport{Conn: clientSide}
	client := tls.Client(transport, &tls.Config{InsecureSkipVerify: true})
	if err := client.HandshakeContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	readWaitConn, err := badtls.NewReadWaitConn(client)
	if err != nil {
		t.Fatal(err)
	}
	conn := withApplicationFeedback(transport, readWaitConn)
	if _, err = io.WriteString(conn, "ping"); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if _, err = bufio.Copy(&got, conn); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), body) || transport.readBytes.Load() != int64(len(body)) || transport.writeBytes.Load() != 4 {
		t.Fatalf("copy lost or duplicated application feedback: bytes=%d read=%d write=%d", got.Len(), transport.readBytes.Load(), transport.writeBytes.Load())
	}
}

// ClientHandshake reports decrypted application bytes only; the handshake and
// session tickets are not counted.
func TestTLSApplicationFeedbackClientHandshake(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	clientSide, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer clientSide.Close()
	serverSide, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	_ = clientSide.SetDeadline(time.Now().Add(5 * time.Second))
	_ = serverSide.SetDeadline(time.Now().Add(5 * time.Second))
	body := bytes.Repeat([]byte("y"), 1000)
	done := serveFeedbackBody(t, serverSide, body)
	transport := &feedbackTransport{Conn: clientSide}
	config, err := NewClient(context.Background(), nil, "example.com", option.OutboundTLSOptions{Enabled: true, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := ClientHandshake(context.Background(), transport, config)
	if err != nil {
		t.Fatal(err)
	}
	if transport.readBytes.Load() != 0 || transport.writeBytes.Load() != 0 {
		t.Fatal("TLS handshake supplied application feedback")
	}
	if _, err = conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) || transport.readBytes.Load() != int64(len(body)) || transport.writeBytes.Load() != 4 {
		t.Fatalf("feedback: delivered=%d read=%d write=%d", len(got), transport.readBytes.Load(), transport.writeBytes.Load())
	}
	// A second TLS layer over the same transport is payload and must not claim it.
	if withApplicationFeedback(transport, conn) != conn {
		t.Fatal("nested TLS claimed transport feedback twice")
	}
}
