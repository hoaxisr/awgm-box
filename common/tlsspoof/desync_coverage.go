package tlsspoof

// maxQueuedFlight — потолок потока для очереди: вмещает любой ClientHello и
// помещается в буфер отправки свежего соединения (на 4.9 — около 30 КиБ данных).
const maxQueuedFlight = 20 << 10

// sentStream копит настоящие сегменты, ушедшие raw: по ним решается, можно ли
// отдать поток ядру без передачи (DesyncSession.Queue).
type sentStream []DesyncPacket

// genuinePacket — сегмент, который сервер примет как данные потока. Всё, что
// его отличает от них (подделка, обманка, искажения, свой TTL), исключает:
// тогда поток передаёт ядро.
func genuinePacket(p DesyncPacket) bool {
	if p.Fake || p.Decoy || p.Fooling != "" || p.TTL != 0 {
		return false
	}
	m := p.Modifiers
	return m == nil || m.Sequence == 0 && m.Ack == 0 && m.Timestamp == 0 && !m.MD5 && !m.BadSum && m.FlagsSet == 0 && m.FlagsUnset == 0
}

func (s *sentStream) mark(p DesyncPacket) {
	if genuinePacket(p) {
		*s = append(*s, p)
	}
}

// covers: каждый байт b ушёл хотя бы одним настоящим сегментом без изменений.
// Узор seqovl до начала сегмента совпадать не обязан.
func (s sentStream) covers(b []byte) bool {
	if len(b) == 0 || len(b) > maxQueuedFlight {
		return false
	}
	sent := make([]bool, len(b))
	for _, p := range s {
		for i := max(0, -p.Offset); i < len(p.Payload) && p.Offset+i < len(b); i++ {
			if p.Payload[i] == b[p.Offset+i] {
				sent[p.Offset+i] = true
			}
		}
	}
	for _, ok := range sent {
		if !ok {
			return false
		}
	}
	return true
}
