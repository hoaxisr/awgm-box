package urltest

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"

	"golang.org/x/sync/semaphore"
)

// Concurrent probes would divide the available bandwidth between them.
var downloadSlot = semaphore.NewWeighted(1)

var ErrDownloadBusy = errors.New("another download check is running")

// Download waits for the shared link before timing a bounded transfer.
func Download(ctx context.Context, detour N.Dialer, link string, maxBytes int, timeout time.Duration) (int64, error) {
	if err := downloadSlot.Acquire(ctx, 1); err != nil {
		return 0, err
	}
	defer downloadSlot.Release(1)
	return measureDownload(ctx, detour, link, maxBytes, timeout)
}

// TryDownload returns ErrDownloadBusy if another probe is active or waiting.
func TryDownload(ctx context.Context, detour N.Dialer, link string, maxBytes int, timeout time.Duration) (int64, error) {
	if !downloadSlot.TryAcquire(1) {
		return 0, ErrDownloadBusy
	}
	defer downloadSlot.Release(1)
	return measureDownload(ctx, detour, link, maxBytes, timeout)
}

func measureDownload(parent context.Context, detour N.Dialer, link string, maxBytes int, timeout time.Duration) (int64, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Range", "bytes=0-"+strconv.Itoa(maxBytes-1))
	req.Header.Set("Accept-Encoding", "identity")
	transport := &http.Transport{
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
		DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
			return detour.DialContext(ctx, network, M.ParseSocksaddr(addr))
		},
		TLSClientConfig: &tls.Config{Time: ntp.TimeFuncFromContext(ctx), RootCAs: adapter.RootPoolFromContext(ctx)},
	}
	start := time.Now()
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return 0, fmt.Errorf("HTTP status %d", resp.StatusCode)
	}
	// CopyN bounds traffic even when the file server ignores Range. Reject
	// short responses (e.g. captive portals or a latency probe's empty body).
	n, err := io.CopyN(io.Discard, resp.Body, int64(maxBytes))
	if err != nil {
		return 0, err
	}
	return int64(float64(n) * 8 / time.Since(start).Seconds() / 1000), nil
}
