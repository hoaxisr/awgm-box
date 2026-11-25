package redirect

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/redir"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func RegisterTProxy(registry *inbound.Registry) {
	inbound.Register[option.TProxyInboundOptions](registry, C.TypeTProxy, NewTProxy)
}

type TProxy struct {
	inbound.Adapter
	ctx      context.Context
	router   adapter.Router
	logger   log.ContextLogger
	listener *listener.Listener
	udpNat   *tun.UDPNat
}

func NewTProxy(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TProxyInboundOptions) (adapter.Inbound, error) {
	tproxy := &TProxy{
		Adapter: inbound.NewAdapter(C.TypeTProxy, tag),
		ctx:     ctx,
		router:  router,
		logger:  logger,
	}
	var udpTimeout time.Duration
	if options.UDPTimeout != 0 {
		udpTimeout = time.Duration(options.UDPTimeout)
	} else {
		udpTimeout = C.UDPTimeout
	}
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	tproxy.udpNat = tun.NewUDPNat(tun.UDPNatOptions{
		Handler:         tproxy,
		Prepare:         tproxy.preparePacketConnection,
		Timeout:         udpTimeout,
		Mapping:         tun.NATMapping(options.UDPMapping),
		Filtering:       tun.NATFiltering(options.UDPFiltering),
		MaxSize:         options.UDPNATMax,
		InterfaceFinder: networkManager.InterfaceFinder(),
	})
	tproxy.listener = listener.New(listener.Options{
		Context:           ctx,
		Logger:            logger,
		Network:           options.Network.Build(),
		Listen:            options.ListenOptions,
		ConnectionHandler: tproxy,
		OOBPacketHandler:  tproxy,
		TProxy:            true,
	})
	return tproxy, nil
}

func (t *TProxy) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	err := t.udpNat.Start()
	if err != nil {
		return err
	}
	scope.Add(t.udpNat.Close)
	err = t.listener.Start()
	if err != nil {
		return err
	}
	scope.Add(t.listener.Close)
	return nil
}

func (t *TProxy) InterfaceUpdated(ctx context.Context) {
	t.udpNat.Purge()
}

func (t *TProxy) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	metadata.Inbound = t.Tag()
	metadata.InboundType = t.Type()
	metadata.Destination = M.SocksaddrFromNet(conn.LocalAddr()).Unwrap()
	t.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	t.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (t *TProxy) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	t.logger.InfoContext(ctx, "inbound packet connection from ", source)
	t.logger.InfoContext(ctx, "inbound packet connection to ", destination)
	var metadata adapter.InboundContext
	metadata.Inbound = t.Tag()
	metadata.InboundType = t.Type()
	metadata.Source = source
	metadata.Destination = destination
	metadata.OriginDestination = t.listener.UDPAddr()
	t.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (t *TProxy) NewPacket(buffer *buf.Buffer, oob []byte, source M.Socksaddr) {
	destination, err := redir.GetOriginalDestinationFromOOB(oob)
	if err != nil {
		t.logger.Warn("process packet from ", source, ": get tproxy destination: ", err)
		return
	}
	t.udpNat.NewPacket([][]byte{buffer.Bytes()}, source, M.SocksaddrFromNetIP(destination), nil)
}

func (t *TProxy) preparePacketConnection(source M.Socksaddr, destination M.Socksaddr, userData any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
	ctx := log.ContextWithNewID(t.ctx)
	writer := &tproxyPacketWriter{
		ctx:         ctx,
		listener:    t.listener,
		source:      source.AddrPort(),
		destination: destination,
	}
	return true, ctx, writer, func(it error) {
		writer.close()
	}
}

type tproxyPacketWriter struct {
	ctx         context.Context
	listener    *listener.Listener
	source      netip.AddrPort
	destination M.Socksaddr
	access      sync.Mutex
	conn        *net.UDPConn
	oob         []byte
	batchConn   tproxyBatchConn
	closed      bool
}

func (w *tproxyPacketWriter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	if destination != w.destination {
		conn, err := w.listenPacket(destination)
		if err != nil {
			return err
		}
		defer conn.Close()
		_, _, err = conn.WriteMsgUDPAddrPort(buffer.Bytes(), redir.TProxyReplySource(destination.Addr), w.source)
		return err
	}
	conn, oob, err := w.cachedConn()
	if err != nil {
		return err
	}
	_, _, err = conn.WriteMsgUDPAddrPort(buffer.Bytes(), oob, w.source)
	return err
}

func (w *tproxyPacketWriter) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	if !C.IsLinux && !C.IsDarwin {
		return nil, false
	}
	return &tproxyPacketBatchWriter{
		tproxyPacketWriter: w,
		sourceAddr:         net.UDPAddrFromAddrPort(w.source),
	}, true
}

// tproxyBatchConn — общий метод ipv4.PacketConn и ipv6.PacketConn.
type tproxyBatchConn interface {
	WriteBatch(ms []ipv4.Message, flags int) (int, error)
}

type tproxyPacketBatchWriter struct {
	*tproxyPacketWriter
	sourceAddr *net.UDPAddr
}

// Батч уходит своим sendmmsg, а не общим писателем из sing: тому некуда
// передать IP_PKTINFO, и ответ ушёл бы с адреса-заглушки сокета, а не с
// адреса, куда клиент слал запрос (awgm-box#21).
func (w *tproxyPacketBatchWriter) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	if len(buffers) == 0 || len(buffers) != len(destinations) {
		buf.ReleaseMulti(buffers)
		return os.ErrInvalid
	}
	var (
		err        error
		batchCount int
	)
	for index, buffer := range buffers {
		destination := destinations[index]
		if destination != w.destination {
			err = E.Errors(err, w.WritePacket(buffer, destination))
			continue
		}
		buffers[batchCount] = buffer
		batchCount++
	}
	if batchCount == 0 {
		return err
	}
	defer buf.ReleaseMulti(buffers[:batchCount])
	batchConn, oob, batchErr := w.cachedBatchConn()
	if batchErr != nil {
		return E.Errors(err, batchErr)
	}
	messages := make([]ipv4.Message, batchCount)
	for index := range messages {
		messages[index] = ipv4.Message{
			Buffers: [][]byte{buffers[index].Bytes()},
			OOB:     oob,
			Addr:    w.sourceAddr,
		}
	}
	for len(messages) > 0 {
		n, writeErr := batchConn.WriteBatch(messages, 0)
		if writeErr != nil {
			return E.Errors(err, writeErr)
		}
		messages = messages[n:]
	}
	return err
}

func (w *tproxyPacketWriter) cachedConn() (*net.UDPConn, []byte, error) {
	w.access.Lock()
	defer w.access.Unlock()
	return w.cachedConnLocked()
}

func (w *tproxyPacketWriter) cachedConnLocked() (*net.UDPConn, []byte, error) {
	if w.closed {
		return nil, nil, net.ErrClosed
	}
	if w.conn == nil {
		conn, err := w.listenPacket(w.destination)
		if err != nil {
			return nil, nil, err
		}
		w.conn = conn
		w.oob = redir.TProxyReplySource(w.destination.Addr)
	}
	return w.conn, w.oob, nil
}

func (w *tproxyPacketWriter) cachedBatchConn() (tproxyBatchConn, []byte, error) {
	w.access.Lock()
	defer w.access.Unlock()
	conn, oob, err := w.cachedConnLocked()
	if err != nil {
		return nil, nil, err
	}
	if w.batchConn == nil {
		if w.destination.Addr.Unmap().Is4() {
			w.batchConn = ipv4.NewPacketConn(conn)
		} else {
			w.batchConn = ipv6.NewPacketConn(conn)
		}
	}
	return w.batchConn, oob, nil
}

// listenPacket открывает сокет ответа за destination. Привязка — к
// адресу-заглушке (redir.TProxyReplyBind), источник ответа задаёт
// IP_PKTINFO из redir.TProxyReplySource при каждой записи.
func (w *tproxyPacketWriter) listenPacket(destination M.Socksaddr) (*net.UDPConn, error) {
	if !destination.IsIP() {
		return nil, E.New("invalid reply source: ", destination)
	}
	var listenConfig net.ListenConfig
	listenConfig.Control = control.Append(listenConfig.Control, control.ReuseAddr())
	listenConfig.Control = control.Append(listenConfig.Control, redir.TProxyWriteBack())
	bindAddr := netip.AddrPortFrom(redir.TProxyReplyBind(destination.Addr), destination.Port)
	packetConn, err := w.listener.ListenPacket(listenConfig, w.ctx, "udp", bindAddr.String())
	if err != nil {
		return nil, err
	}
	return packetConn.(*net.UDPConn), nil
}

func (w *tproxyPacketWriter) close() {
	w.access.Lock()
	defer w.access.Unlock()
	w.closed = true
	common.Close(common.PtrOrNil(w.conn))
}
