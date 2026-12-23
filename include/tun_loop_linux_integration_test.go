//go:build linux && integration

package include

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const tunLoopConfig = `{"log":{"disabled":true},
"inbounds":[{"type":"tun","tag":"tun-in","interface_name":"tunself0","address":["172.18.0.1/30","fdfe:dcba:9876::1/126"]},
{"type":"tun","tag":"tun-in1","interface_name":"tunself1","address":["172.18.1.1/30"]}],
"endpoints":[{"type":"wireguard","tag":"wg","system":true,"name":"wgsys0","address":["10.66.0.2/24"],"private_key":"AOSQxvjtcQUKBnf14c+ytL7msTnAyrYy9EMOABsBr2k=","peers":[{"public_key":"T+3+4UwqfN9bQTgArVH8GOHV6x895FBf673whChV3U0=","allowed_ips":["10.66.0.0/24"]}]}]}`

func ipCommand(t *testing.T, lines ...string) {
	t.Helper()
	for _, line := range lines {
		output, err := exec.Command("ip", strings.Fields(line)...).CombinedOutput()
		require.NoError(t, err, "ip %s: %s", line, output)
	}
}

// newTunLoopNamespace: unbound sockets reach tunself0 for 198.51.100.0/24 and 2001:db8:5::/64.
func newTunLoopNamespace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("CAP_NET_ADMIN required")
	}
	interfaces, err := net.Interfaces()
	require.NoError(t, err)
	if len(interfaces) != 1 {
		t.Skip("run in an empty network namespace: unshare -rn")
	}
	ipCommand(t, "link set lo up")
	for _, name := range []string{"wan0", "site0", "lan0"} {
		ipCommand(t, "link add "+name+" type dummy", "link set "+name+" up")
		t.Cleanup(func() { ipCommand(t, "link del "+name) })
	}
	ipCommand(t,
		"addr add 203.0.113.1/24 dev wan0", "addr add 2001:db8:1::1/64 dev wan0 nodad",
		"addr add 10.0.0.1/24 dev lan0",
		"addr add 192.0.2.1/24 dev site0", "addr add 2001:db8:2::1/64 dev site0 nodad",
		"route add default via 203.0.113.2", "-6 route add default via 2001:db8:1::2",
		"route add 10.77.0.0/24 via 192.0.2.2", "-6 route add 2001:db8:77::/64 via 2001:db8:2::2",
	)
}

func startTunLoopBox(t *testing.T, config string) context.Context {
	ctx := Context(context.Background())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(config))
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	t.Cleanup(func() { instance.Close() })
	require.NoError(t, instance.Start())
	return ctx
}

func addTunLoopRoutes(t *testing.T) {
	ipCommand(t, "route add 198.51.100.0/24 dev tunself0", "-6 route add 2001:db8:5::/64 dev tunself0")
}

var errSocketProbed = errors.New("socket probed")

func boundInterface(conn syscall.RawConn) (string, error) {
	var index int
	err := control.Raw(conn, func(fd uintptr) error {
		var err error
		index, err = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX)
		return err
	})
	if err != nil || index == 0 {
		return "", err
	}
	netInterface, err := net.InterfaceByIndex(index)
	if err != nil {
		return fmt.Sprint("unknown index ", index), nil
	}
	return netInterface.Name, nil
}

// socketInterfaces returns the interface each kind of socket is bound to before it connects.
func socketInterfaces(t *testing.T, ctx context.Context, options option.DialerOptions, address string) (map[string]string, error) {
	t.Helper()
	return dialerSocketInterfaces(t, dialer.Options{Context: ctx, Options: options, DirectOutbound: true}, address)
}

func dialerSocketInterfaces(t *testing.T, options dialer.Options, address string) (map[string]string, error) {
	t.Helper()
	ctx := options.Context
	result := make(map[string]string)
	destination := M.ParseSocksaddr(address)
	var network string
	options.Options.SocketControl = func(_, _ string, conn syscall.RawConn) error {
		name, err := boundInterface(conn)
		result[network] = name
		return errors.Join(errSocketProbed, err)
	}
	outboundDialer, err := dialer.NewWithOptions(options)
	require.NoError(t, err)
	for _, network = range []string{N.NetworkTCP, N.NetworkUDP} {
		_, err = outboundDialer.DialContext(ctx, network, destination)
		if !errors.Is(err, errSocketProbed) {
			return result, err
		}
	}
	packetConn, err := outboundDialer.ListenPacket(ctx, destination)
	if err != nil {
		return result, err
	}
	defer packetConn.Close()
	rawConn, err := packetConn.(syscall.Conn).SyscallConn()
	require.NoError(t, err)
	result["listen"], err = boundInterface(rawConn)
	return result, err
}

func requireSocketInterfaces(t *testing.T, ctx context.Context, options option.DialerOptions, address string, expected string) {
	t.Helper()
	result, err := socketInterfaces(t, ctx, options, address)
	require.NoError(t, err, address)
	require.Equal(t, map[string]string{"tcp": expected, "udp": expected, "listen": expected}, result, address)
}

func TestTunLoopBind(t *testing.T) {
	newTunLoopNamespace(t)
	ctx := startTunLoopBox(t, tunLoopConfig)
	addTunLoopRoutes(t)
	ipCommand(t, "route add 198.51.101.0/24 dev tunself1", "-6 route add fe80::1/128 dev tunself0")
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	require.Contains(t, networkManager.InterfaceMonitor().MyInterfaces(), "wgsys0")

	for address, expected := range map[string]string{
		"198.51.100.10:443":     "wan0", // routed to our TUN
		"[2001:db8:5::10]:443":  "wan0",
		"198.51.101.10:443":     "wan0",
		"203.0.114.1:443":       "", // default route
		"10.0.0.2:443":          "", // connected
		"10.0.0.1:443":          "", // own address
		"127.0.0.1:443":         "",
		"10.77.0.1:443":         "", // static route
		"[2001:db8:77::1]:443":  "",
		"10.66.0.5:443":         "", // system interface of an endpoint
		"0.0.0.0:0":             "",
		"[fe80::1%tunself0]:53": "",
	} {
		requireSocketInterfaces(t, ctx, option.DialerOptions{}, address, expected)
	}

	t.Run("not a direct outbound", func(t *testing.T) {
		result, err := dialerSocketInterfaces(t, dialer.Options{Context: ctx}, "198.51.100.10:443")
		require.NoError(t, err)
		require.Equal(t, map[string]string{"tcp": "", "udp": "", "listen": ""}, result)
	})

	t.Run("explicit binding", func(t *testing.T) {
		requireSocketInterfaces(t, ctx, option.DialerOptions{AbstractDialerOptions: option.AbstractDialerOptions{BindInterface: "site0"}}, "198.51.100.10:443", "site0")
		bindAddress := option.DialerOptions{}
		require.NoError(t, json.Unmarshal([]byte(`{"inet4_bind_address":"192.0.2.1"}`), &bindAddress))
		requireSocketInterfaces(t, ctx, bindAddress, "198.51.100.10:443", "")
	})

	t.Run("routing mark", func(t *testing.T) {
		ipCommand(t, "rule add fwmark 0x77 lookup 77", "route add default via 192.0.2.2 table 77")
		defer ipCommand(t, "rule del fwmark 0x77 lookup 77")
		requireSocketInterfaces(t, ctx, option.DialerOptions{AbstractDialerOptions: option.AbstractDialerOptions{RoutingMark: 0x77}}, "198.51.100.10:443", "")
		ctx := startTunLoopBox(t, `{"log":{"disabled":true},"inbounds":[{"type":"tun","interface_name":"tunself2","address":["172.18.2.1/30"]}],"route":{"default_mark":119}}`)
		ipCommand(t, "route add 198.51.102.0/24 dev tunself2")
		requireSocketInterfaces(t, ctx, option.DialerOptions{}, "198.51.102.10:443", "")
		requireSocketInterfaces(t, ctx, option.DialerOptions{AbstractDialerOptions: option.AbstractDialerOptions{RoutingMark: 0x78}}, "198.51.102.10:443", "wan0")
	})

	t.Run("destination port", func(t *testing.T) {
		ipCommand(t, "rule add dport 53 lookup 78", "route add 10.0.0.0/24 dev tunself0 table 78")
		defer ipCommand(t, "rule del dport 53 lookup 78")
		requireSocketInterfaces(t, ctx, option.DialerOptions{}, "10.0.0.2:53", "wan0")
		requireSocketInterfaces(t, ctx, option.DialerOptions{}, "10.0.0.2:80", "")
	})

	waitDefaultInterface := func(name string) {
		require.Eventually(t, func() bool {
			defaultInterface := networkManager.InterfaceMonitor().DefaultInterface()
			if defaultInterface == nil {
				return name == ""
			}
			return defaultInterface.Name == name
		}, 10*time.Second, 50*time.Millisecond)
	}
	requireRefused := func(address string) {
		result, err := socketInterfaces(t, ctx, option.DialerOptions{}, address)
		require.ErrorIs(t, err, tun.ErrNoRoute)
		require.Empty(t, result)
	}

	t.Run("no default interface", func(t *testing.T) {
		ipCommand(t, "route del default", "-6 route del default")
		waitDefaultInterface("")
		requireRefused("198.51.100.10:443")
		requireRefused("[2001:db8:5::10]:443")
		requireSocketInterfaces(t, ctx, option.DialerOptions{}, "10.77.0.1:443", "")
		requireSocketInterfaces(t, ctx, option.DialerOptions{}, "[2001:db8:99::1]:443", "") // unreachable
		ipCommand(t, "route add 224.0.0.0/4 dev tunself0")
		requireSocketInterfaces(t, ctx, option.DialerOptions{}, "239.1.1.1:443", "")
	})

	t.Run("default interface is our tun", func(t *testing.T) {
		ipCommand(t, "route add default dev tunself0")
		waitDefaultInterface("tunself0")
		requireRefused("198.51.100.10:443")
		ipCommand(t, "-6 route add default dev tunself0")
		requireSocketInterfaces(t, ctx, option.DialerOptions{}, "[::]:0", "")
	})

	t.Run("platform", func(t *testing.T) {
		platformContext := service.ContextWith[adapter.PlatformInterface](ctx, struct{ adapter.PlatformInterface }{})
		requireSocketInterfaces(t, platformContext, option.DialerOptions{}, "198.51.100.10:443", "")
	})
}

func TestTunLoopBindConfiguredInterface(t *testing.T) {
	for _, testCase := range []struct{ route, address, expected string }{
		{`{"auto_detect_interface":true}`, "10.0.0.2:53", "lan0"},
		{`{"default_interface":"site0"}`, "198.51.100.10:443", "site0"},
	} {
		t.Run(testCase.route, func(t *testing.T) {
			newTunLoopNamespace(t)
			ctx := startTunLoopBox(t, strings.TrimSuffix(tunLoopConfig, "}")+`,"route":`+testCase.route+"}")
			addTunLoopRoutes(t)
			ipCommand(t, "rule add dport 53 lookup 78", "route add 10.0.0.0/24 dev tunself0 table 78")
			defer ipCommand(t, "rule del dport 53 lookup 78")
			requireSocketInterfaces(t, ctx, option.DialerOptions{}, testCase.address, testCase.expected)
		})
	}
}

func TestTunLoopBindNetNs(t *testing.T) {
	newTunLoopNamespace(t)
	holder := exec.Command("unshare", "-n", "sleep", "60")
	require.NoError(t, holder.Start())
	defer func() {
		holder.Process.Kill()
		holder.Wait()
	}()
	netNs := fmt.Sprintf("/proc/%d/ns/net", holder.Process.Pid)
	self, err := os.Readlink("/proc/self/ns/net")
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		target, err := os.Readlink(netNs)
		return err == nil && target != self
	}, 5*time.Second, 10*time.Millisecond)

	t.Run("dialer", func(t *testing.T) {
		ctx := startTunLoopBox(t, tunLoopConfig)
		addTunLoopRoutes(t)
		tunInterface, err := net.InterfaceByName("tunself0")
		require.NoError(t, err)
		// an unrelated interface with the same index in the other namespace
		for _, line := range []string{
			fmt.Sprintf("link add foreign0 index %d type dummy", tunInterface.Index),
			"link set foreign0 up", "route add 198.51.100.0/24 dev foreign0",
		} {
			output, err := exec.Command("nsenter", append([]string{"--net=" + netNs, "ip"}, strings.Fields(line)...)...).CombinedOutput()
			require.NoError(t, err, "%s: %s", line, output)
		}
		result := "not dialed"
		outboundDialer, err := dialer.NewWithOptions(dialer.Options{Context: ctx, DirectOutbound: true, Options: option.DialerOptions{AbstractDialerOptions: option.AbstractDialerOptions{
			NetNs: netNs,
			SocketControl: func(_, _ string, conn syscall.RawConn) error {
				var err error
				result, err = boundInterface(conn)
				return errors.Join(errSocketProbed, err)
			},
		}}})
		require.NoError(t, err)
		_, err = outboundDialer.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("198.51.100.10:443"))
		require.ErrorIs(t, err, errSocketProbed)
		require.Empty(t, result)
	})

	t.Run("tun inbound", func(t *testing.T) {
		startTunLoopBox(t, fmt.Sprintf(`{"log":{"disabled":true},"inbounds":[{"type":"tun","interface_name":"tunself2","address":["172.18.0.1/30"],"netns":%q}]}`, netNs))
	})
}

func TestTunLoopBindExternalConfiguration(t *testing.T) {
	newTunLoopNamespace(t)
	ipCommand(t, "tuntap add mode tun name tunself0", "addr add 172.18.0.1/30 dev tunself0", "link set tunself0 up mtu 1500")
	t.Cleanup(func() { ipCommand(t, "link del tunself0") })
	ctx := startTunLoopBox(t, `{"log":{"disabled":true},"inbounds":[{"type":"tun","interface_name":"tunself0","mtu":1500,"address":["172.18.0.1/30"],"external_configuration":true}]}`)
	addTunLoopRoutes(t)
	requireSocketInterfaces(t, ctx, option.DialerOptions{}, "198.51.100.10:443", "wan0")
}

func TestTunLoopBindWithoutTun(t *testing.T) {
	ctx := startTunLoopBox(t, `{"log":{"disabled":true}}`)
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	destination := M.ParseSocksaddr("198.51.100.10:443")
	require.Zero(t, testing.AllocsPerRun(100, func() {
		networkManager.RoutesToTun(destination, 0)
	}), "netlink must not be queried")
}

func BenchmarkTunLoopBind(b *testing.B) {
	for _, name := range []string{"without tun", "with tun"} {
		b.Run(name, func(b *testing.B) {
			ctx := Context(context.Background())
			options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(`{"log":{"disabled":true}}`))
			require.NoError(b, err)
			instance, err := box.New(box.Options{Context: ctx, Options: options})
			require.NoError(b, err)
			defer instance.Close()
			networkManager := service.FromContext[adapter.NetworkManager](ctx)
			if name == "with tun" {
				networkManager.RegisterTunInterface(1 << 30)
			}
			packetConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
			require.NoError(b, err)
			defer packetConn.Close()
			rawConn, err := packetConn.(*net.UDPConn).SyscallConn()
			require.NoError(b, err)
			bindFunc := networkManager.TunLoopBindFunc(0)
			b.ReportAllocs()
			for b.Loop() {
				if err = bindFunc("udp4", "198.51.100.10:443", rawConn); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestTunLoopICMP(t *testing.T) {
	newTunLoopNamespace(t)
	config := func(extra string) string {
		return strings.TrimSuffix(tunLoopConfig, "}") + `,"outbounds":[{"type":"direct","tag":"direct"},{"type":"direct","tag":"marked","routing_mark":119},{"type":"direct","tag":"bound","bind_interface":"wan0"}]` + extra + "}"
	}
	requireAction := func(t *testing.T, instance *box.Box, tag string, address string, expected adapter.PreMatchAction) {
		t.Helper()
		outbound, loaded := instance.Outbound().Outbound(tag)
		require.True(t, loaded)
		var destination netip.Addr
		if address != "" {
			destination = netip.MustParseAddr(address)
		}
		require.Equal(t, expected, outbound.(adapter.FlowOutbound).PreMatchFlow(N.NetworkICMP, destination), "%s %s", tag, address)
	}
	t.Run("default", func(t *testing.T) {
		instance := regressionBox(t, config(""))
		addTunLoopRoutes(t)
		ipCommand(t, "rule add fwmark 0x77 lookup 77", "route add default via 192.0.2.2 table 77", "route add 10.67.0.0/24 dev wgsys0")
		defer ipCommand(t, "rule del fwmark 0x77 lookup 77")
		requireAction(t, instance, "direct", "198.51.100.10", adapter.PreMatchReject)
		requireAction(t, instance, "direct", "2001:db8:5::10", adapter.PreMatchReject)
		requireAction(t, instance, "direct", "", adapter.PreMatchFlow) // not resolved yet
		for _, address := range []string{"203.0.114.1", "10.0.0.2", "10.77.0.1", "10.67.0.1", "2001:db8:77::1"} {
			requireAction(t, instance, "direct", address, adapter.PreMatchFlow)
		}
		requireAction(t, instance, "marked", "198.51.100.10", adapter.PreMatchFlow)
		requireAction(t, instance, "bound", "198.51.100.10", adapter.PreMatchFlow)
		require.NoError(t, instance.Network().RegisterAutoRedirectOutputMark(0x77))
		requireAction(t, instance, "direct", "198.51.100.10", adapter.PreMatchFlow)
	})
	t.Run("auto_detect_interface", func(t *testing.T) {
		instance := regressionBox(t, config(`,"route":{"auto_detect_interface":true}`))
		addTunLoopRoutes(t)
		requireAction(t, instance, "direct", "198.51.100.10", adapter.PreMatchFlow)
	})
}
