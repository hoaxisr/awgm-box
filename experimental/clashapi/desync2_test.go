package clashapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	outboundAdapter "github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/protocol/desync2"
	"github.com/sagernet/sing/service"
)

type diagnosticDesync2Outbound struct {
	*desyncAPIOutbound
	clears   int
	snapshot *desync2.Snapshot
}

func (o *diagnosticDesync2Outbound) DesyncStats() desync2.Snapshot {
	if o.snapshot != nil {
		return *o.snapshot
	}
	return desync2.Snapshot{Version: 1, Current: "split", Reason: "test", Partition: "p", Entries: map[string]*desync2.Entry{}}
}

func TestDesync2DiagnosticsRemainUsableWithFullLearningCache(t *testing.T) {
	snapshot := desync2.Snapshot{Version: 1, Entries: make(map[string]*desync2.Entry)}
	now := time.Now()
	for index := 0; index < 16384; index++ {
		snapshot.Entries[fmt.Sprintf("host:%d.example", index)] = &desync2.Entry{
			Updated:    now.Add(time.Duration(index) * time.Second),
			Strategies: map[string]desync2.Score{"fake_split": {Success: 1, LastReason: strings.Repeat("network error ", 100)}},
		}
	}
	outbound := &diagnosticDesync2Outbound{
		desyncAPIOutbound: &desyncAPIOutbound{Adapter: outboundAdapter.NewAdapter(C.TypeDesync2, "dpi", []string{"tcp", "udp"}, nil)},
		snapshot:          &snapshot,
	}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), &desyncAPIOutboundManager{outbounds: []adapter.Outbound{outbound}})
	response := httptest.NewRecorder()
	desync2Router(ctx).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/?outbound=dpi", nil))
	if response.Code != http.StatusOK || response.Body.Len() > 64*1024 {
		t.Fatalf("diagnostics exceed rpcd budget: status=%d bytes=%d", response.Code, response.Body.Len())
	}
	var result struct {
		Outbounds map[string]desync2DiagnosticSnapshot `json:"outbounds"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	value := result.Outbounds["dpi"]
	if value.EntryCount != 16384 || !value.EntriesTruncated || len(value.Entries) == 0 || len(value.Entries) > 64 {
		t.Fatalf("incorrect bounded diagnostics: total=%d shown=%d truncated=%v", value.EntryCount, len(value.Entries), value.EntriesTruncated)
	}
	if value.Entries["host:16383.example"] == nil {
		t.Fatal("most recent destination is missing")
	}
	if len(snapshot.Entries) != 16384 {
		t.Fatal("diagnostic truncation changed persisted learning")
	}
}
func (o *diagnosticDesync2Outbound) ClearDesync() error { o.clears++; return nil }
func TestDesync2APIAuthenticationStatsClear(t *testing.T) {
	a := &diagnosticDesync2Outbound{desyncAPIOutbound: &desyncAPIOutbound{Adapter: outboundAdapter.NewAdapter(C.TypeDesync2, "dpi", []string{"tcp", "udp"}, nil)}}
	b := &diagnosticDesync2Outbound{desyncAPIOutbound: &desyncAPIOutbound{Adapter: outboundAdapter.NewAdapter(C.TypeDesync2, "other", []string{"tcp", "udp"}, nil)}}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), &desyncAPIOutboundManager{outbounds: []adapter.Outbound{a, b}})
	handler := authentication("secret")(desync2Router(ctx))
	request := httptest.NewRequest(http.MethodDelete, "/?outbound=dpi", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || a.clears != 0 {
		t.Fatal("unauthenticated clear changed state")
	}
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		request = httptest.NewRequest(method, "/?outbound=dpi", nil)
		request.Header.Set("Authorization", "Bearer secret")
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != 200 || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %d %s", method, response.Code, response.Body)
		}
		var result struct {
			Capability string                      `json:"capability"`
			Outbounds  map[string]desync2.Snapshot `json:"outbounds"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if result.Capability != desync2.Capability || len(result.Outbounds) != 1 || result.Outbounds["dpi"].Current != "split" {
			t.Fatalf("bad stats %s", response.Body)
		}
	}
	if a.clears != 1 || b.clears != 0 {
		t.Fatal("clear not isolated to selected outbound")
	}
	request = httptest.NewRequest(http.MethodGet, "/?outbound=missing", nil)
	request.Header.Set("Authorization", "Bearer secret")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 404 {
		t.Fatal("missing outbound did not return404")
	}
}

func (o *diagnosticDesync2Outbound) ControlDesync(action string, request desync2.ControlRequest) error {
	if request.Host != "example.org" || action != "pin" || request.Strategy != "test-id" {
		return fmt.Errorf("invalid control request")
	}
	o.clears++
	return nil
}

func TestDesync2ControlRequiresAuthenticationAndValidRequest(t *testing.T) {
	outbound := &diagnosticDesync2Outbound{desyncAPIOutbound: &desyncAPIOutbound{Adapter: outboundAdapter.NewAdapter(C.TypeDesync2, "dpi", []string{"tcp", "udp"}, nil)}}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), &desyncAPIOutboundManager{outbounds: []adapter.Outbound{outbound}})
	handler := authentication("secret")(desync2Router(ctx))
	for _, test := range []struct {
		name, body, token string
		status            int
	}{
		{name: "unauthenticated", body: `{"outbound":"dpi","host":"example.org","strategy":"test-id"}`, status: 401},
		{name: "valid pin", body: `{"outbound":"dpi","host":"example.org","strategy":"test-id"}`, token: "secret", status: 200},
		{name: "unknown field", body: `{"outbound":"dpi","host":"example.org","strategy":"test-id","ignored":true}`, token: "secret", status: 400},
		{name: "trailing JSON", body: `{"outbound":"dpi"}{}`, token: "secret", status: 400},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/pin", strings.NewReader(test.body))
			if test.token != "" {
				request.Header.Set("Authorization", "Bearer "+test.token)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status=%d: %s", response.Code, response.Body)
			}
		})
	}
	if outbound.clears != 1 {
		t.Fatal("invalid requests changed learning")
	}
}

func TestNestedUDPSnapshotReportsTruncation(t *testing.T) {
	snapshot := desync2.Snapshot{Version: 1, Entries: map[string]*desync2.Entry{}, UDP: &desync2.Snapshot{Version: 1, Entries: map[string]*desync2.Entry{}}}
	for i := 0; i < 200; i++ {
		snapshot.UDP.Entries[fmt.Sprintf("host:%d.example:443", i)] = &desync2.Entry{Updated: time.Now(), Strategies: map[string]desync2.Score{"test": {LastReason: strings.Repeat("details", 100)}}}
	}
	bounded, size := boundedDesync2Snapshot(snapshot, 60000)
	if size > 60000 || bounded.UDP == nil || bounded.UDP.EntryCount != 200 || !bounded.UDP.EntriesTruncated {
		t.Fatalf("UDP diagnostic bounds lost: %+v bytes=%d", bounded.UDP, size)
	}
	if len(snapshot.UDP.Entries) != 200 {
		t.Fatal("diagnostic view modified live snapshot")
	}
	data, err := json.Marshal(bounded)
	if err != nil {
		t.Fatal(err)
	}
	var decoded desync2.Snapshot
	if err = json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
}
