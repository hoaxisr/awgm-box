package desync2

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	engine "github.com/sagernet/sing-box/common/desync2"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func initialForLearning() []byte {
	// Nonempty public source CIDs permit passive reply correlation. Tests of
	// ambiguous zero-CID traffic use initialWithSourceForTest("") explicitly.
	b := make([]byte, 48)
	b[0] = 0xc0
	binary.BigEndian.PutUint32(b[1:], 1)
	b[5] = 8
	b[14] = 8
	copy(b[15:23], "client00")
	b[23] = 0
	b[24] = 23
	return b
}

type learningPacketConn struct {
	net.PacketConn
	started, done chan struct{}
	once          sync.Once
}

func (*learningPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
func (c *learningPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	close(c.started)
	<-c.done
	return 0, nil, net.ErrClosed
}
func (c *learningPacketConn) Close() error { c.once.Do(func() { close(c.done) }); return nil }

type learningPacketDialer struct{ N.Dialer }

func (learningPacketDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return &learningPacketConn{started: make(chan struct{}), done: make(chan struct{})}, nil
}

func TestSniffedUDPIdentityFeedsControl(t *testing.T) {
	a := adaptiveForTest(t)
	a.options.Adaptive.Timeout = badoption.Duration(10 * time.Millisecond)
	// An empty datagram program permits an isolated timeout probe without
	// transmitting packets or requiring raw-socket privileges.
	a.setCatalog([]option.Desync2OutboundOptions{{Profiles: []option.Desync2Profile{}}})
	h := &Outbound{ctx: context.Background(), options: a.options, adaptive: a, udpAdaptive: a, dialer: learningPacketDialer{}}
	target := M.ParseSocksaddr("192.0.2.1:443")
	metadata := &adapter.InboundContext{Network: "udp", Destination: target, Domain: "EXAMPLE.ORG."}
	ctx := adapter.WithContext(context.Background(), metadata)
	conn, err := h.ListenPacket(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	readDone := make(chan struct{})
	go func() { defer close(readDone); _, _, _ = conn.ReadFrom(make([]byte, 1024)) }()
	<-conn.(*engine.PacketConn).PacketConn.(*learningPacketConn).started
	defer func() { conn.Close(); <-readDone }()
	if _, err = conn.WriteTo(initialForLearning(), target.UDPAddr()); err != nil {
		t.Fatal(err)
	}
	other := M.ParseSocksaddr("192.0.2.2:443")
	if _, err = conn.WriteTo(initialForLearning(), other.UDPAddr()); err != nil {
		t.Fatal(err)
	}
	hostKeys := destinationKeys(M.ParseSocksaddr("example.org:443"), h.networkPartition())
	otherKeys := destinationKeys(other, h.networkPartition())
	deadline := time.Now().Add(time.Second)
	for {
		stats := a.Stats()
		if stats.Entries[hostKeys[0]] != nil && stats.Entries[otherKeys[0]] != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("UDP timeout learned the wrong identities: %+v", stats.Entries)
		}
		time.Sleep(time.Millisecond)
	}
	requireQUICFailed(t, a, hostKeys[0], a.catalogIDs[0])
	if a.Stats().Entries[destinationKeys(target, h.networkPartition())[0]] != nil {
		t.Fatal("sniffed flow was learned under a numeric identity")
	}
	if err := h.ControlDesync("pin", ControlRequest{Host: "example.org", Network: "udp", Strategy: a.catalogIDs[0]}); err != nil {
		t.Fatal(err)
	}
	if a.Stats().Entries[hostKeys[0]].Pinned != a.catalogIDs[0] {
		t.Fatal("hostname pin did not apply to the learned identity")
	}
	if err := h.ControlDesync("unpin", ControlRequest{Host: "example.org", Network: "udp"}); err != nil {
		t.Fatal(err)
	}
	if a.Stats().Entries[hostKeys[0]].Pinned != "" {
		t.Fatal("hostname unpin did not apply to the learned identity")
	}
}

// requireQUICFailed checks each strategy's QUIC-attributed evidence: a
// recorded QUIC failure, no QUIC success and an unbroken QUIC failure streak.
func requireQUICFailed(t *testing.T, a *Adaptive, key string, ids ...string) {
	t.Helper()
	entry := a.Stats().Entries[key]
	if entry == nil {
		t.Fatal("no learned entry")
	}
	for _, id := range ids {
		score := entry.Strategies[id]
		if score.QUICLastFailure.IsZero() || !score.QUICLastSuccess.IsZero() || score.forProtocol("quic").ConsecutiveFailures == 0 {
			t.Fatalf("strategy %s lost QUIC failure evidence: %+v", id, score)
		}
	}
}

// quicEvidence sums the QUIC-attributed scores of every learned strategy.
func quicEvidence(a *Adaptive, key string) (failures uint64, streak int, succeeded bool) {
	if entry := a.Stats().Entries[key]; entry != nil {
		for _, score := range entry.Strategies {
			quic := score.forProtocol("quic")
			failures += quic.Failure
			streak += quic.ConsecutiveFailures
			succeeded = succeeded || !score.QUICLastSuccess.IsZero()
		}
	}
	return
}

func TestUDPTimeoutStopsLearningAfterClose(t *testing.T) {
	a := adaptiveForTest(t)
	a.setCatalog(udpCatalog(a.options))
	address := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}
	state := &udpLearning{adaptive: a, ctx: context.Background(), flows: map[string]*udpLearningEndpoint{}}
	if _, err := state.selectSentOptions(initialForLearning(), address); err != nil {
		t.Fatal(err)
	}
	state.close()
	state.expire(address.String())
	state.receive(300*1024, address)
	if len(a.Stats().Entries) != 0 {
		t.Fatal("closed UDP session modified learning")
	}
}

func TestRelearnCancellationIsOwnedByOutbound(t *testing.T) {
	a := adaptiveForTest(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h := &Outbound{adaptive: a, ctx: ctx}
	a.relearnContext, a.relearnDone = context.WithCancel(context.Background())
	keys := destinationKeys(M.ParseSocksaddr("example.org:443"), 0)
	if err := h.scheduleRelearn(keys, true); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	active := a.relearnActive
	a.mu.Unlock()
	if active != 0 {
		t.Fatal("background verifier leaked")
	}
}

func TestUDPLearningRespectsGlobalProbeBudget(t *testing.T) {
	a := adaptiveForTest(t)
	a.setCatalog(udpCatalog(a.options))
	a.options.Adaptive.MaxConcurrent = 1
	states := make([]*udpLearning, 0, 20)
	for i := 0; i < 20; i++ {
		state := &udpLearning{adaptive: a, ctx: context.Background(), flows: map[string]*udpLearningEndpoint{}}
		states = append(states, state)
		address := M.ParseSocksaddrHostPort(fmt.Sprintf("192.0.2.%d", i+1), 443)
		if _, err := state.selectSentOptions(initialForLearning(), address.UDPAddr()); err != nil {
			t.Fatal(err)
		}
	}
	if active := a.Stats().Active; active != 16 {
		t.Fatalf("active UDP probes=%d, expected global budget16", active)
	}
	for _, state := range states {
		state.close()
	}
	if a.Stats().Active != 0 {
		t.Fatal("UDP close leaked probe permits")
	}
}

func TestQUICScoreTracksLatestOutcome(t *testing.T) {
	a := adaptiveForTest(t)
	a.setCatalog(udpCatalog(a.options))
	keys := destinationKeys(M.ParseSocksaddr("192.0.2.1:443"), 0)
	id := a.catalogIDs[0]
	a.recordProtocol(keys, id, "timeout", outcomeFailure, 0, true)
	requireQUICFailed(t, a, keys[0], id)
	a.recordProtocol(keys, id, "verified transfer", outcomeVerified, 0, true)
	score := a.Stats().Entries[keys[0]].Strategies[id]
	if score.QUICLastSuccess.IsZero() || score.QUICLastSuccess.Before(score.QUICLastFailure) || score.forProtocol("quic").ConsecutiveFailures != 0 {
		t.Fatalf("verified QUIC traffic was not recorded as recovery: %+v", score)
	}
	a.recordProtocol(keys, id, "new timeout", outcomeFailure, 0, true)
	score = a.Stats().Entries[keys[0]].Strategies[id]
	if score.QUICLastFailure.Before(score.QUICLastSuccess) || score.forProtocol("quic").ConsecutiveFailures != 1 {
		t.Fatalf("historic success hid a new QUIC failure: %+v", score)
	}
}

func TestUDPUnbanClearsQUICFailures(t *testing.T) {
	a := adaptiveForTest(t)
	a.setCatalog(udpCatalog(a.options))
	keys := destinationKeys(M.ParseSocksaddr("192.0.2.1:443"), 0)
	for i := 0; i < 3; i++ {
		a.recordProtocol(keys, a.catalogIDs[i], "timeout", outcomeFailure, 0, true)
	}
	requireQUICFailed(t, a, keys[0], a.catalogIDs[:3]...)
	if err := a.control(keys, "unban", ""); err != nil {
		t.Fatal(err)
	}
	for _, id := range a.catalogIDs[:3] {
		score := a.Stats().Entries[keys[0]].Strategies[id]
		if quic := score.forProtocol("quic"); !score.QUICLastFailure.IsZero() || quic.ConsecutiveFailures != 0 || !quic.LastFailure.IsZero() {
			t.Fatalf("unban left QUIC failure evidence: %+v", score)
		}
	}
}

func TestQUICReplyRemainsInconclusiveAfterLargeTransfer(t *testing.T) {
	a := adaptiveForTest(t)
	a.setCatalog(udpCatalog(a.options))
	target := M.ParseSocksaddr("192.0.2.1:443")
	state := &udpLearning{adaptive: a, ctx: context.Background(), flows: map[string]*udpLearningEndpoint{}}
	defer state.close()
	if _, err := state.selectSentOptions(initialForLearning(), target.UDPAddr()); err != nil {
		t.Fatal(err)
	}
	state.receive(16*1024, target.UDPAddr())
	state.expire(target.String())
	key := destinationKeys(target, 0)[0]
	score := a.Stats().Entries[key].Strategies[a.catalogIDs[0]]
	if score.Failure != 0 || score.Verified != 0 || a.Stats().Active != 0 {
		t.Fatalf("short QUIC response failed or leaked permit: %+v", score)
	}
	state.receive(256*1024, target.UDPAddr())
	if score := a.Stats().Entries[key].Strategies[a.catalogIDs[0]]; score.Verified != 0 || score.Handshakes != 1 || !score.QUICLastSuccess.IsZero() {
		t.Fatal("late passive bytes promoted strategy")
	}
}

func TestUnknownUDPRepliesDoNotChangeLearning(t *testing.T) {
	indication := []byte{0, 0x11, 0, 0, 0x21, 0x12, 0xa4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	for _, tc := range []struct {
		name    string
		payload []byte
	}{
		{name: "empty"},
		{name: "unknown", payload: []byte("opaque non-request")},
		{name: "STUN indication", payload: indication},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := adaptiveForTest(t)
			address := M.ParseSocksaddr("192.0.2.1:443")
			keys := destinationKeys(address, 0)
			for _, id := range a.catalogIDs {
				a.recordProtocol(keys, id, "QUIC timeout", outcomeFailure, 0, true)
			}
			before := a.Stats()
			state := &udpLearning{adaptive: a, ctx: context.Background(), flows: map[string]*udpLearningEndpoint{}}
			defer state.close()
			if _, err := state.selectSentOptions(tc.payload, address.UDPAddr()); err != nil {
				t.Fatal(err)
			}
			state.receive(1, address.UDPAddr())
			state.receive(300*1024, address.UDPAddr())
			after := a.Stats()
			if after.Active != 0 || !reflect.DeepEqual(before.Entries, after.Entries) {
				t.Error("unrecognized exchange changed recipe scores or reserved a probe")
			}
		})
	}
}

func TestUnknownUDPRepliesCannotSupplyQUICRecovery(t *testing.T) {
	for _, verifyBytes := range []int{1024, 512 * 1024} {
		t.Run(fmt.Sprintf("verify_bytes=%d", verifyBytes), func(t *testing.T) {
			a := adaptiveForTest(t)
			a.options.Adaptive.VerifyBytes = verifyBytes
			address := M.ParseSocksaddr("192.0.2.1:443")
			keys := destinationKeys(address, 0)
			quic := &udpLearning{adaptive: a, ctx: context.Background(), flows: map[string]*udpLearningEndpoint{}}
			defer quic.close()
			candidate, err := quic.selectSentOptions(initialForLearning(), address.UDPAddr())
			if err != nil {
				t.Fatal(err)
			}
			// The established QUIC flow can recover after other attempts fail.
			for _, id := range a.catalogIDs {
				a.recordProtocol(keys, id, "QUIC timeout", outcomeFailure, 0, true)
			}
			_, streak, _ := quicEvidence(a, keys[0])
			unknown := &udpLearning{adaptive: a, ctx: context.Background(), flows: map[string]*udpLearningEndpoint{}}
			defer unknown.close()
			if _, err = unknown.selectSentOptions([]byte("keepalive"), address.UDPAddr()); err != nil {
				t.Fatal(err)
			}
			threshold := max(256*1024, verifyBytes)
			quic.receive(threshold-1, address.UDPAddr())
			unknown.receive(1, address.UDPAddr())
			unknown.receive(threshold, address.UDPAddr())
			if _, after, succeeded := quicEvidence(a, keys[0]); after != streak || succeeded {
				t.Error("unrelated replies or sub-threshold QUIC traffic recovered QUIC")
			}
			for _, score := range a.Stats().Entries[keys[0]].Strategies {
				if score.Verified != 0 {
					t.Error("unrelated replies promoted a recipe")
				}
			}
			quic.receive(1, address.UDPAddr())
			if _, after, succeeded := quicEvidence(a, keys[0]); after != streak || succeeded || a.Stats().Entries[keys[0]].Strategies[strategyID(candidate)].Verified != 0 {
				t.Error("QUIC recovered from a passive byte threshold")
			}
		})
	}
}

func TestRecognizedUDPRequestsRetainFeedback(t *testing.T) {
	stun := []byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	discord := make([]byte, 74)
	binary.BigEndian.PutUint16(discord, 1)
	binary.BigEndian.PutUint16(discord[2:], 70)
	for _, tc := range []struct {
		name    string
		payload []byte
	}{
		{name: "STUN", payload: stun},
		{name: "Discord discovery", payload: discord},
	} {
		for _, reply := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reply=%v", tc.name, reply), func(t *testing.T) {
				a := adaptiveForTest(t)
				address := M.ParseSocksaddr("192.0.2.1:443")
				state := &udpLearning{adaptive: a, ctx: context.Background(), flows: map[string]*udpLearningEndpoint{}}
				defer state.close()
				candidate, err := state.selectSentOptions(tc.payload, address.UDPAddr())
				if err != nil {
					t.Fatal(err)
				}
				if a.Stats().Active != 1 {
					t.Fatal("recognized request did not reserve a probe")
				}
				if reply {
					state.receive(1, address.UDPAddr())
				} else {
					state.expire(address.String())
				}
				snapshot := a.Stats()
				score := snapshot.Entries[destinationKeys(address, 0)[0]].Strategies[strategyID(candidate)]
				if snapshot.Active != 0 || (reply && (score.Verified != 1 || score.Failure != 0)) || (!reply && (score.Failure != 1 || score.Verified != 0)) {
					t.Fatalf("recognized feedback lost: active=%d score=%+v", snapshot.Active, score)
				}
			})
		}
	}
}

func TestQUICScoreIgnoresOtherUDPProtocols(t *testing.T) {
	stun := []byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	discord := make([]byte, 74)
	binary.BigEndian.PutUint16(discord, 1)
	binary.BigEndian.PutUint16(discord[2:], 70)
	for _, tc := range []struct {
		name    string
		payload []byte
		known   bool
	}{
		{"STUN", stun, true},
		{"Discord discovery", discord, true},
		{"unknown", []byte("opaque"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := adaptiveForTest(t)
			a.setCatalog(udpCatalog(a.options))
			target := M.ParseSocksaddr("192.0.2.1:443")
			keys := destinationKeys(target, 0)
			newFlow := func(payload []byte) *udpLearning {
				s := &udpLearning{adaptive: a, ctx: context.Background(), flows: map[string]*udpLearningEndpoint{}}
				t.Cleanup(s.close)
				if _, err := s.selectSentOptions(payload, target.UDPAddr()); err != nil {
					t.Fatal(err)
				}
				return s
			}
			for range 3 {
				s := newFlow(tc.payload)
				s.expire(target.String())
				s.close()
			}
			var failures uint64
			if entry := a.Stats().Entries[keys[0]]; entry != nil {
				for _, score := range entry.Strategies {
					failures += score.Failure
				}
			}
			if tc.known && failures != 3 || !tc.known && failures != 0 {
				t.Fatalf("ordinary UDP timeout learning changed: failures=%d", failures)
			}
			if quicFailures, streak, _ := quicEvidence(a, keys[0]); quicFailures != 0 || streak != 0 {
				t.Error("non-QUIC timeouts were attributed to QUIC")
			}
			// Keep an established flow able to demonstrate genuine QUIC recovery.
			recovering := newFlow(initialForLearning())
			for range 3 {
				s := newFlow(initialForLearning())
				s.expire(target.String())
				s.close()
			}
			quicFailures, streak, _ := quicEvidence(a, keys[0])
			if quicFailures != 3 || streak != 3 {
				t.Fatalf("genuine QUIC failures were not learned: failures=%d streak=%d", quicFailures, streak)
			}
			other := newFlow(tc.payload)
			other.receive(300*1024, target.UDPAddr())
			other.close()
			var successes uint64
			for _, score := range a.Stats().Entries[keys[0]].Strategies {
				successes += score.Success
			}
			if tc.known && successes != 1 || !tc.known && successes != 0 {
				t.Fatalf("ordinary UDP success learning changed: successes=%d", successes)
			}
			if _, after, succeeded := quicEvidence(a, keys[0]); after != streak || succeeded {
				t.Error("non-QUIC reply cleared genuine QUIC failure")
			}
			recovering.receive(256*1024, target.UDPAddr())
			if _, after, succeeded := quicEvidence(a, keys[0]); after != streak || succeeded {
				t.Fatal("passively observed QUIC traffic recovered QUIC")
			}
		})
	}
}

func TestQUICScorePersistenceIgnoresLegacyUDPScores(t *testing.T) {
	a := adaptiveForTest(t)
	a.setCatalog(udpCatalog(a.options))
	a.store = new(memoryStore)
	keys := destinationKeys(M.ParseSocksaddr("192.0.2.1:443"), 0)
	for _, id := range a.catalogIDs[:3] {
		// Old snapshots cannot identify which UDP protocol supplied the score.
		a.observe(keys, id, "UDP response timeout", false, 0)
	}
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	b := adaptiveForTest(t)
	b.setCatalog(udpCatalog(b.options))
	b.store = a.store
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	for _, id := range b.catalogIDs[:3] {
		score := b.Stats().Entries[keys[0]].Strategies[id]
		if score.Failure != 1 {
			t.Fatal("legacy UDP learning was lost")
		}
		if !score.QUICLastFailure.IsZero() || score.forProtocol("quic").Failure != 0 {
			t.Fatal("legacy UDP scores were attributed to QUIC")
		}
		b.recordProtocol(keys, id, "QUIC timeout", outcomeFailure, 0, true)
	}
	if err := b.Flush(); err != nil {
		t.Fatal(err)
	}
	c := adaptiveForTest(t)
	c.setCatalog(udpCatalog(c.options))
	c.store = b.store
	if err := c.Load(); err != nil {
		t.Fatal(err)
	}
	requireQUICFailed(t, c, keys[0], c.catalogIDs[:3]...)
	if err := c.control(keys, "unban", c.catalogIDs[0]); err != nil {
		t.Fatal(err)
	}
	if score := c.Stats().Entries[keys[0]].Strategies[c.catalogIDs[0]]; !score.QUICLastFailure.IsZero() || score.forProtocol("quic").ConsecutiveFailures != 0 {
		t.Fatalf("strategy-specific unban did not clear QUIC failure: %+v", score)
	}
	requireQUICFailed(t, c, keys[0], c.catalogIDs[1:3]...)
}

func TestQUICRankingSurvivesLoad(t *testing.T) {
	for _, scenario := range []string{"recovered", "healthy among failures", "all failed"} {
		t.Run(scenario, func(t *testing.T) {
			a := adaptiveForTest(t)
			a.setCatalog(udpCatalog(a.options))
			a.store = &partitionStore{data: map[string][]byte{}}
			destination := M.ParseSocksaddr("example.org:8443")
			keys := destinationKeys(destination, 0)
			fail := func(i int) { a.recordProtocol(keys, a.catalogIDs[i], "timeout", outcomeFailure, 0, true) }
			success := func(i int) { a.recordProtocol(keys, a.catalogIDs[i], "verified", outcomeVerified, 0, true) }
			switch scenario {
			case "recovered":
				fail(0)
				fail(1)
				success(0)
				success(1)
				fail(2)
			case "healthy among failures":
				success(0)
				fail(1)
				fail(2)
				fail(3)
			default:
				for i := 0; i < 3; i++ {
					fail(i)
				}
			}
			if err := a.Flush(); err != nil {
				t.Fatal(err)
			}
			loaded := adaptiveForTest(t)
			loaded.setCatalog(a.catalog)
			loaded.store = a.store
			if err := loaded.Load(); err != nil {
				t.Fatal(err)
			}
			h := &Outbound{options: loaded.options, adaptive: adaptiveForTest(t), udpAdaptive: loaded}
			if scenario == "all failed" {
				requireQUICFailed(t, loaded, keys[0], loaded.catalogIDs[:3]...)
			} else {
				winner := loaded.catalogIDs[0]
				if scenario == "recovered" {
					winner = loaded.catalogIDs[1]
				}
				if strategyID(loaded.rankedProtocol(keys, 1, "quic")[0]) != winner {
					t.Error("known healthy recipe lost its preference")
				}
			}
			// Recipe 2 failed in every scenario, so only a pin can rank it first.
			request := ControlRequest{Host: destination.String(), Network: "udp", Strategy: loaded.catalogIDs[2]}
			if err := h.ControlDesync("pin", request); err != nil {
				t.Fatal(err)
			}
			if strategyID(loaded.rankedProtocol(keys, 1, "quic")[0]) != request.Strategy {
				t.Error("learned QUIC scores overrode a pin")
			}
			if err := h.ControlDesync("unpin", request); err != nil {
				t.Fatal(err)
			}
			requireQUICFailed(t, loaded, keys[0], request.Strategy)
			if err := h.ControlDesync("unban", request); err != nil {
				t.Fatal(err)
			}
			if score := loaded.Stats().Entries[keys[0]].Strategies[request.Strategy]; !score.QUICLastFailure.IsZero() || score.forProtocol("quic").ConsecutiveFailures != 0 {
				t.Errorf("unban did not permit a recovery attempt: %+v", score)
			}
			h.InterfaceUpdated(context.Background())
			if loaded.Stats().Entries[destinationKeys(destination, h.networkPartition())[0]] != nil {
				t.Error("new route inherited QUIC evidence")
			}
		})
	}
}

func TestQUICProtocolScoreSurvivesLoadAndIgnoresSTUN(t *testing.T) {
	a := adaptiveForTest(t)
	a.setCatalog(udpCatalog(a.options))
	a.store = &partitionStore{data: map[string][]byte{}}
	keys := destinationKeys(M.ParseSocksaddr("example.org:443"), 0)
	id := a.catalogIDs[0]
	a.recordUDP(keys, id, "timeout", outcomeFailure, 0, "quic")
	a.recordUDP(keys, id, "recovered", outcomeVerified, 0, "quic")
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	loaded := adaptiveForTest(t)
	loaded.setCatalog(a.catalog)
	loaded.store = a.store
	if err := loaded.Load(); err != nil {
		t.Fatal(err)
	}
	if quic := loaded.Stats().Entries[keys[0]].Strategies[id].forProtocol("quic"); quic.Success != 1 || quic.Failure != 1 || quic.ConsecutiveFailures != 0 {
		t.Fatalf("persistence lost the QUIC recovery: %+v", quic)
	}
	loaded.recordUDP(keys, id, "failed again", outcomeFailure, 0, "quic")
	// An unrelated protocol must not reset the QUIC failure streak.
	loaded.recordUDP(keys, id, "STUN reply", outcomeVerified, 0, "stun")
	score := loaded.Stats().Entries[keys[0]].Strategies[id]
	if quic := score.forProtocol("quic"); quic.ConsecutiveFailures != 1 || quic.Success != 1 || score.forProtocol("stun").Success != 1 {
		t.Fatalf("STUN success changed QUIC evidence: %+v", score)
	}
}
