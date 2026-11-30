package tlsspoof

import (
	"errors"
	"slices"

	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

// CoversWith сообщает, что после отправки next весь b уйдёт настоящими
// raw-сегментами.
func (d *DesyncSession) CoversWith(b []byte, next DesyncPacket) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	sent := slices.Clip(d.sent)
	sent.mark(next)
	return sent.covers(b)
}

// Queue отдаёт b ядру как уже отправленные данные: в режиме TCP_REPAIR они
// встают в очередь отправки без передачи, а ACK и повторы ядро ведёт как
// обычно. Отступление от forkop: тот пишет их в сокет, и следом за разрезанными
// сегментами на провод уходит тот же ClientHello целиком.
//
// queued — сколько байт принято; остаток вызывающий пишет обычным путём (так же
// при отказе включить режим). Ошибка — только если режим не удалось выключить:
// такой сокет копил бы данные молча.
//
// Пока режим включён, ядро отвергает чтение из сокета (EPERM).
func (d *DesyncSession) Queue(b []byte) (queued int, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	controlErr := control.Conn(d.s.tcpConn, func(raw uintptr) error {
		fd := int(raw)
		if unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR, unix.TCP_REPAIR_ON) != nil {
			return nil
		}
		defer func() {
			// без window probe — сегмента, которого нет у обычного соединения
			off := unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR, unix.TCP_REPAIR_OFF_NO_WP)
			if errors.Is(off, unix.EINVAL) { // Linux before 4.19
				off = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR, unix.TCP_REPAIR_OFF)
			}
			if off != nil {
				err = E.Cause(off, "desync: leave TCP_REPAIR")
			}
		}()
		if unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR_QUEUE, tcpSendQueue) != nil {
			return nil
		}
		for queued < len(b) {
			n, writeErr := unix.Write(fd, b[queued:])
			if writeErr != nil || n <= 0 {
				break // очередь полна и т. п. — досылает обычная запись
			}
			queued += n
		}
		return nil
	})
	if err == nil && controlErr != nil && queued == 0 {
		err = controlErr
	}
	return queued, err
}
