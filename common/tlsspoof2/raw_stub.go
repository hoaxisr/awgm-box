//go:build !linux

package tlsspoof2

import (
	"net"

	E "github.com/sagernet/sing/common/exceptions"
)

// desync2 injects raw packets on Linux only; the generic spoofer that
// shares this package's packet code is not used outside Linux.
const PlatformSupported = false

func newRawSpoofer(conn net.Conn, method Method) (rawSpoofer, error) {
	return nil, E.New("desync2: raw packets require Linux")
}
