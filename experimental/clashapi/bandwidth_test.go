package clashapi

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	M "github.com/sagernet/sing/common/metadata"
)

type blockedDownload struct {
	adapter.Outbound
	started chan M.Socksaddr
}

func TestManualDownloadDuringGroupCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		proxy := blockedDownload{started: make(chan M.Socksaddr, 1)}
		groupCtx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = urltest.Download(groupCtx, proxy, "http://sample.invalid/file", 1024, time.Minute)
		}()
		<-proxy.started

		ctx := context.WithValue(t.Context(), CtxKeyProxy, adapter.Outbound(proxy))
		response := httptest.NewRecorder()
		testProxyBandwidth(&Server{ctx: t.Context()})(response, httptest.NewRequestWithContext(ctx, http.MethodPost, "/", nil))
		if response.Code != http.StatusTooManyRequests {
			t.Fatalf("manual request during group check: HTTP %d", response.Code)
		}
		select {
		case <-proxy.started:
			t.Fatal("busy manual request opened a connection")
		default:
		}
		cancel()
		<-done
	})
}

func (b blockedDownload) DialContext(ctx context.Context, _ string, addr M.Socksaddr) (net.Conn, error) {
	b.started <- addr
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestManualDownloadCancellation(t *testing.T) {
	proxy := blockedDownload{started: make(chan M.Socksaddr, 1)}
	ctx := context.WithValue(t.Context(), CtxKeyProxy, adapter.Outbound(proxy))
	handler := testProxyBandwidth(&Server{ctx: t.Context()})
	probe, cancel := context.WithCancel(ctx)
	defer cancel()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		handler(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", nil).WithContext(probe))
	}()
	select {
	case addr := <-proxy.started:
		if addr.Fqdn != "speed.cloudflare.com" || addr.Port != 443 {
			t.Fatalf("unexpected download destination %v", addr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("download did not use the requested outbound")
	}
	second := httptest.NewRecorder()
	handler(second, httptest.NewRequest(http.MethodPost, "/", nil).WithContext(ctx))
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("concurrent download returned %d", second.Code)
	}
	cancel()
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("download continued after cancellation")
	}
}
