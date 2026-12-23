//go:build !linux

package route

import (
	"os"
	"syscall"

	M "github.com/sagernet/sing/common/metadata"
)

func routeInterfaceIndex(conn syscall.RawConn, destination M.Socksaddr) (int, error) {
	return 0, os.ErrInvalid
}
