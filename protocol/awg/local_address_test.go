package awg

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/log"
	tun "github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// recordingRouter запоминает назначение, с которым эндпоинт отдал соединение.
type recordingRouter struct {
	adapter.Router
	destination M.Socksaddr
}

func (r *recordingRouter) RouteConnectionEx(_ context.Context, _ net.Conn, metadata adapter.InboundContext, _ N.CloseHandlerFunc) {
	r.destination = metadata.Destination
}

func (r *recordingRouter) RoutePacketConnectionEx(_ context.Context, _ N.PacketConn, metadata adapter.InboundContext, _ N.CloseHandlerFunc) {
	r.destination = metadata.Destination
}

func (r *recordingRouter) PreMatch(adapter.InboundContext, []byte) adapter.PreMatchResult {
	return adapter.PreMatchResult{Action: adapter.PreMatchReject}
}

// Своим считается только сам адрес интерфейса, а не вся его подсеть.
func TestLocalAddressMatchesInterfaceAddressOnly(t *testing.T) {
	router := &recordingRouter{}
	ep := &Endpoint{
		Adapter: endpoint.NewAdapter("awg", "awg-ep", nil, nil),
		address: []netip.Prefix{netip.MustParsePrefix("10.82.0.1/24"), netip.MustParsePrefix("fd00::1/64")},
		router:  router,
		logger:  log.NewNOPFactory().Logger(),
	}
	source := M.ParseSocksaddr("10.82.0.7:40000")
	for _, tc := range []struct {
		name, destination, routed string
		verdict                   tun.FlowAction
	}{
		{"own-v4", "10.82.0.1:80", "127.0.0.1:80", tun.ActionAccept},
		{"own-v6", "[fd00::1]:80", "[::1]:80", tun.ActionAccept},
		{"neighbor-v4", "10.82.0.2:80", "10.82.0.2:80", tun.ActionReject},
		{"neighbor-v6", "[fd00::2]:80", "[fd00::2]:80", tun.ActionReject},
	} {
		destination := M.ParseSocksaddr(tc.destination)
		t.Run("tcp/"+tc.name, func(t *testing.T) {
			ep.NewConnectionEx(t.Context(), nil, source, destination, nil)
			if router.destination.String() != tc.routed {
				t.Fatalf("routed to %s, want %s", router.destination, tc.routed)
			}
		})
		t.Run("udp/"+tc.name, func(t *testing.T) {
			ep.NewPacketConnectionEx(t.Context(), nil, source, destination, nil)
			if router.destination.String() != tc.routed {
				t.Fatalf("routed to %s, want %s", router.destination, tc.routed)
			}
		})
		t.Run("flow/"+tc.name, func(t *testing.T) {
			verdict := ep.JudgeFlow(6, source.AddrPort(), destination.AddrPort(), nil)
			if verdict.Action != tc.verdict {
				t.Fatalf("verdict %v, want %v", verdict.Action, tc.verdict)
			}
		})
	}
}
