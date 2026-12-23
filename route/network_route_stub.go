//go:build !linux

package route

import (
	"os"

	M "github.com/sagernet/sing/common/metadata"
)

func routeInterfaceIndex(destination M.Socksaddr, mark uint32) (int, error) {
	return 0, os.ErrInvalid
}
