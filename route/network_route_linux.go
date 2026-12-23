package route

import (
	"encoding/binary"
	"os"
	"syscall"

	"github.com/sagernet/netlink/nl"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"

	"golang.org/x/sys/unix"
)

// routeInterfaceIndex asks the kernel where the socket would be routed.
// netlink.RouteGetWithOptions accepts neither a mark nor a port, and routing rules may match both.
func routeInterfaceIndex(conn syscall.RawConn, destination M.Socksaddr) (int, error) {
	var mark int
	err := control.Raw(conn, func(fd uintptr) error {
		var err error
		mark, err = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
		return err
	})
	if err != nil {
		return 0, err
	}
	message := &nl.RtMsg{}
	message.Family = unix.AF_INET
	if destination.Addr.Is6() {
		message.Family = unix.AF_INET6
	}
	message.Dst_len = uint8(destination.Addr.BitLen())
	request := nl.NewNetlinkRequest(unix.RTM_GETROUTE, unix.NLM_F_REQUEST)
	request.AddData(message)
	request.AddData(nl.NewRtAttr(unix.RTA_DST, destination.Addr.AsSlice()))
	request.AddData(nl.NewRtAttr(unix.RTA_MARK, nl.Uint32Attr(uint32(mark))))
	request.AddData(nl.NewRtAttr(unix.RTA_DPORT, binary.BigEndian.AppendUint16(nil, destination.Port)))
	routes, err := request.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWROUTE)
	if err != nil {
		return 0, err
	}
	for _, route := range routes {
		attributes, err := nl.ParseRouteAttr(route[unix.SizeofRtMsg:])
		if err != nil {
			return 0, err
		}
		for _, attribute := range attributes {
			if attribute.Attr.Type == unix.RTA_OIF {
				return int(binary.NativeEndian.Uint32(attribute.Value)), nil
			}
		}
	}
	return 0, os.ErrNotExist
}
