//go:build !linux && !darwin

package desync2

import (
	"fmt"
	"net"
)

func writeUrgent(net.Conn) error { return fmt.Errorf("desync: OOB requires Linux or Darwin") }
