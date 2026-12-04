package group

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type bandwidthMember struct {
	adapter.Outbound
	address string
}

func (m *bandwidthMember) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	if dest.String() != "sample.invalid:80" {
		return nil, fmt.Errorf("unexpected destination %v", dest)
	}
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, m.address)
}

func testBandwidthOptions() option.BandwidthTestOptions {
	return option.BandwidthTestOptions{
		URL: "http://sample.invalid/file", MinKbps: 2000, MaxBytes: 65536,
		Timeout: badoption.Duration(time.Second), Interval: badoption.Duration(time.Minute),
	}
}

func TestBandwidthSelection(t *testing.T) {
	options := testBandwidthOptions()
	b, err := newBandwidthTest(&options, log.NewNOPFactory().Logger())
	if err != nil {
		t.Fatal(err)
	}
	history := urltest.NewHistoryStorage()
	var members []adapter.Outbound
	var slow [4]atomic.Bool
	var calls [4]atomic.Int32
	for i, tag := range []string{"primary", "backup", "low-rtt", "fourth"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.Header.Get("Range") != "bytes=0-65535" || r.Header.Get("Accept-Encoding") != "identity" {
				t.Errorf("unexpected %s with headers %v", r.Method, r.Header)
			}
			calls[i].Add(1)
			w.WriteHeader(http.StatusPartialContent)
			w.(http.Flusher).Flush()
			if slow[i].Load() {
				time.Sleep(400 * time.Millisecond)
			}
			_, _ = w.Write(make([]byte, options.MaxBytes))
		}))
		t.Cleanup(srv.Close)
		member := &bandwidthMember{newMockTestOutbound(tag), srv.Listener.Addr().String()}
		members = append(members, member)
		history.StoreURLTestHistory(tag, &adapter.URLTestHistory{Time: time.Now(), Delay: []uint16{5, 200, 80, 300}[i]})
	}
	ug := &URLTestGroup{history: history, outbounds: members, bandwidth: b, tolerance: 10, interruptGroup: interrupt.NewGroup()}
	fg := &FallbackGroup{history: history, outbounds: members, bandwidth: b, interruptGroup: interrupt.NewGroup()}
	check := func(wantURL, wantFallback string) {
		t.Helper()
		ug.performUpdateCheck()
		fg.performUpdateCheck()
		for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
			u, _ := ug.Select(network)
			f, _ := fg.Select(network)
			if u.Tag() != wantURL || f.Tag() != wantFallback {
				t.Fatalf("%s: selected %s/%s, want %s/%s", network, u.Tag(), f.Tag(), wantURL, wantFallback)
			}
		}
	}
	check("primary", "primary")
	// The first reachable alternative without a measurement outranks a
	// failed primary. A measurement of a different nested path is stale.
	previous := bandwidthSnapshot{
		"primary": {leaf: "primary", priority: bandwidthFailed},
		"backup":  {leaf: "old-leaf", priority: bandwidthFailed},
	}
	b.samples.Store(&previous)
	check("low-rtt", "backup")
	b.samples.Store(nil)
	slow[0].Store(true)
	b.round(t.Context(), members, history, members[0])
	check("low-rtt", "backup")
	if calls[0].Load() != 1 || calls[1].Load() != 1 || calls[2].Load() != 1 || calls[3].Load() != 0 {
		t.Fatal("first round must probe the active member and just two alternatives")
	}
	slow[0].Store(false)
	b.round(t.Context(), members, history, members[2])
	check("primary", "primary")
	if calls[3].Load() != 1 {
		t.Fatal("next round skipped the untested alternative")
	}
	for i := range slow {
		slow[i].Store(true)
	}
	b.round(t.Context(), members, history, members[0])
	b.round(t.Context(), members, history, members[0])
	check("primary", "primary")
}

func TestBandwidthRejectsIncompleteSamples(t *testing.T) {
	options := testBandwidthOptions()
	b, _ := newBandwidthTest(&options, log.NewNOPFactory().Logger())
	for _, code := range []int{200, 204, 302, 500} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
			_, _ = w.Write([]byte("short"))
		}))
		member := &bandwidthMember{newMockTestOutbound("test"), srv.Listener.Addr().String()}
		if _, err := b.measure(t.Context(), member); err == nil {
			t.Errorf("HTTP %d passed", code)
		}
		srv.Close()
	}
}

func TestBandwidthRoundPreservesPublishedSnapshot(t *testing.T) {
	options := testBandwidthOptions()
	b, _ := newBandwidthTest(&options, log.NewNOPFactory().Logger())
	member := newMockTestOutbound("primary")
	members := []adapter.Outbound{member}
	history := urltest.NewHistoryStorage()
	old := bandwidthSnapshot{"primary": {leaf: "primary", priority: bandwidthPassed}}
	b.samples.Store(&old)

	if !b.round(t.Context(), members, history, member) {
		t.Fatal("missing latency history must invalidate the previous sample")
	}
	current := b.samples.Load()
	if len(old) != 1 || len(*current) != 0 {
		t.Fatalf("published snapshots: old %v, current %v", old, *current)
	}
	if b.round(t.Context(), members, history, member) || current != b.samples.Load() {
		t.Fatal("unchanged round replaced the published snapshot")
	}
}

func TestBandwidthShutdownCancelsDownload(t *testing.T) {
	seen := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(seen)
		<-r.Context().Done()
	}))
	defer srv.Close()
	member := &bandwidthMember{newMockTestOutbound("node"), srv.Listener.Addr().String()}
	history := urltest.NewHistoryStorage()
	history.StoreURLTestHistory("node", &adapter.URLTestHistory{Time: time.Now(), Delay: 10})
	options := testBandwidthOptions()
	options.Timeout = badoption.Duration(time.Minute)
	b, _ := newBandwidthTest(&options, log.NewNOPFactory().Logger())
	b.start(t.Context(), []adapter.Outbound{member}, history,
		func() adapter.Outbound { return member }, func(bool) bool { return true }, func() { t.Error("published cancelled sample") })
	b.latencyReady()
	select {
	case <-seen:
	case <-time.After(5 * time.Second):
		t.Fatal("probe did not start")
	}
	before := time.Now()
	b.stop()
	if time.Since(before) > 2*time.Second {
		t.Fatal("shutdown waited for the download timeout")
	}
}

func TestBandwidthOptionsRejectInvalidLimits(t *testing.T) {
	for name, modify := range map[string]func(*option.BandwidthTestOptions){
		"url":         func(o *option.BandwidthTestOptions) { o.URL = "file:///test" },
		"credentials": func(o *option.BandwidthTestOptions) { o.URL = "https://name:password@example.org/test" },
		"rate":        func(o *option.BandwidthTestOptions) { o.MinKbps = 0 },
		"bytes":       func(o *option.BandwidthTestOptions) { o.MaxBytes = 1 << 29 },
		"timeout":     func(o *option.BandwidthTestOptions) { o.Timeout = 0 },
		"interval":    func(o *option.BandwidthTestOptions) { o.Interval = badoption.Duration(time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			options := testBandwidthOptions()
			modify(&options)
			if _, err := newBandwidthTest(&options, log.NewNOPFactory().Logger()); err == nil {
				t.Fatal("invalid option was accepted")
			}
		})
	}
}
