package tlsspoof

import "testing"

// Ядру можно отдать поток без передачи, только если каждый его байт ушёл raw в
// виде, который сервер примет.
func TestSentStreamCovers(t *testing.T) {
	b := []byte("0123456789")
	part := func(from, to int) DesyncPacket { return DesyncPacket{Payload: b[from:to], Offset: from} }
	covers := func(packets ...DesyncPacket) bool {
		var s sentStream
		for _, p := range packets {
			s.mark(p)
		}
		return s.covers(b)
	}
	if !covers(part(5, 10), part(0, 5)) {
		t.Error("reordered parts cover the stream")
	}
	// seqovl: байты узора перед сегментом, в том числе до начала потока.
	if !covers(DesyncPacket{Payload: []byte("xx01234"), Offset: -2}, DesyncPacket{Payload: []byte("xx56789"), Offset: 3}) {
		t.Error("overlap pattern must not hide bytes already sent correctly")
	}
	if covers(part(0, 5), part(6, 10)) || covers() {
		t.Error("gap or nothing sent")
	}
	if covers(part(0, 5), DesyncPacket{Payload: []byte("xxxxx"), Offset: 5}) {
		t.Error("different bytes are not the stream")
	}
	var s sentStream
	s.mark(part(0, 10))
	if s.covers(nil) || s.covers(append(b[:10:10], 'A')) {
		t.Error("empty or longer stream is not covered")
	}
	// Что сервер отбросит или не получит.
	for name, spoil := range map[string]func(p *DesyncPacket){
		"fake":      func(p *DesyncPacket) { p.Fake = true },
		"decoy":     func(p *DesyncPacket) { p.Decoy = true },
		"fooling":   func(p *DesyncPacket) { p.Fooling = "badsum" },
		"ttl":       func(p *DesyncPacket) { p.TTL = 3 },
		"seq":       func(p *DesyncPacket) { p.Modifiers = &DesyncPacketModifiers{Sequence: 1} },
		"ack":       func(p *DesyncPacket) { p.Modifiers = &DesyncPacketModifiers{Ack: 1} },
		"timestamp": func(p *DesyncPacket) { p.Modifiers = &DesyncPacketModifiers{Timestamp: -1000} },
		"md5":       func(p *DesyncPacket) { p.Modifiers = &DesyncPacketModifiers{MD5: true} },
		"badsum":    func(p *DesyncPacket) { p.Modifiers = &DesyncPacketModifiers{BadSum: true} },
		"flags set": func(p *DesyncPacket) { p.Modifiers = &DesyncPacketModifiers{FlagsSet: 2} },
		"flags off": func(p *DesyncPacket) { p.Modifiers = &DesyncPacketModifiers{FlagsUnset: 16} },
	} {
		p := part(0, 10)
		spoil(&p)
		if covers(p) {
			t.Errorf("%s packet counted as delivered", name)
		}
	}
	harmless := part(0, 10)
	harmless.Modifiers = &DesyncPacketModifiers{TimestampFirst: true, RandomIPID: true}
	harmless.Window, harmless.Fragment = 1234, 24
	if !covers(harmless) {
		t.Error("window, fragmentation and option order keep the segment valid")
	}
}

// Поток, который может не поместиться в буфер отправки, в очередь не ставится:
// при частичной постановке ядро отбрасывало бы подтверждения и соединение
// стояло до срока записи.
func TestSentStreamDoesNotQueueLargeFlights(t *testing.T) {
	for size, want := range map[int]bool{17 << 10: true, maxQueuedFlight: true, maxQueuedFlight + 1: false} {
		b := make([]byte, size)
		var s sentStream
		s.mark(DesyncPacket{Payload: b})
		if got := s.covers(b); got != want {
			t.Errorf("%d bytes: covers=%v want %v", size, got, want)
		}
	}
}
