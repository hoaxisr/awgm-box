# desync2 (awgm-box)

Outbound type `desync2` is desync v2 ported from sing-box-forkop
(https://github.com/miuirussia/sing-box-forkop, `main` at `014bbe35b`,
commits `bdb85d60c`, `5edfab8f5`..`014bbe35b`). It lives next to v1 (`desync`):
packages `common/desync2`, `common/tlsspoof2`, `protocol/desync2`, options
`option.Desync2OutboundOptions`, CLI `sing-box desync2`, Clash API `/desync2`,
cache.db bucket `desync2`. v1 code is not shared or changed.

Differences from forkop:

- `common/tlsspoof2` is forkop's `common/tlsspoof` with the kernel-without-NET_NS
  fallback (`SocketNetNSCookie`, `singleNamespace`): Keenetic 4.9 kernels have
  neither `SO_NETNS_COOKIE` nor `SIOCGSKNS`.
- `adaptive.quic_fallback` is not supported and rejected: the QUIC->TCP fallback
  needs forkop's sing-tun patch (ICMP Port Unreachable for a rejected flow) and
  router hooks that awgm-box does not carry. QUIC stages in profiles still run.
- TLS application feedback over forked sing-vmess Vision is not carried.

License: sing-box is GPLv3. Flowseal blobs and Zapret recipes keep their MIT
notices in `FLOWSEAL_LICENSE` and `ZAPRET_LICENSE`.

## Engine (forkop README)

The v2 engine executes ordered, protocol-filtered profiles. `NewConn`,
`NewUDPConn`, and `NewPacketConn` wrap direct sockets. Pass options resolved by
`option.NormalizeDesync2Options`; compose `SocketControl` with the direct dialer's
controls before TCP connect when using per-stage AutoTTL.

Profiles select a network, optional destination port ranges and payload kinds.
The first matching profile runs. Stage payload filters narrow operations within
that profile. Unmatched traffic passes unchanged. TCP assembles the first TLS
ClientHello or HTTP headers across writes (256 KiB, 250 ms), then runs the program
once. Incomplete assembly flushes the original bytes. Bodies, later records and
application data are sent once. Out-of-range semantic markers are skipped, as in
Zapret2. `tlsrec` must be first and portable `split` must be last.

Portable `split` writes ordered stream pieces. `tlsrec` inserts TLS record headers
without changing handshake bytes. IPv4 `ip_id: "zero"` sets DF so Linux preserves zero under IP_HDRINCL.
`oob` sends an actual socket urgent byte on Linux/macOS. `disoob` queues the
urgent byte with MSG_OOB in TCP_REPAIR, so kernel retransmissions retain urgent
semantics. Raw operations use Linux TCP_REPAIR and require
CAP_NET_RAW and CAP_NET_ADMIN. The original bytes are queued without ordinary
transmission; the kernel owns ACKs and loss recovery. Fakes use exact per-stage
sequence, ACK, timestamp, flags, checksum and TTL modifiers. As in upstream, a
fake with no rejection modifier may reach the peer. Unknown markers do not invent
packet positions. `multisplit` sequence overlap repeats the configured blob pattern
before the initial sequence. The raw sender preserves the source tuple, namespace,
routing mark and interface and segments to the path MTU.

Every raw-capable connection retains the repair-aware reader before any writes;
reader copy cannot unwrap it during the first flight. Cancellation, half-close,
partial failures, caller deadline changes and adaptive first-flight deadlines keep
the transport lifecycle semantics of the original engine.

UDP uses the session socket for ordinary fake and real datagrams. IPv6 extension
fakes use a namespace/routing-aware raw injector preserving the same source tuple. Counts are bounded
per destination; `out_range` is inclusive and one-based (default first datagram).
Fake TTL is restored before the real send, including on failure. `udplen` performs
Zapret2 byte appending/truncation with optional size bounds and repeated pattern.
`stunpad` separately adds a STUN Binding PADDING attribute with four-byte
alignment and an updated message length. A valid final FINGERPRINT is recomputed;
integrity-protected messages, RESPONSE-PORT and malformed messages pass unchanged.
It does not decrypt or rebuild QUIC; original authenticated packet bytes remain
unchanged when appending padding outside the packet. All operations are planned
before sending any fake, so an invalid plan cannot partially execute.

Passive UDP learning requires a nonempty client source CID to attribute QUIC
replies. Zero-CID exchanges remain inconclusive, including timeout feedback;
their packets and established recipe still pass through normally. A fixed-bit
short packet alone cannot distinguish QUIC from opaque traffic on the endpoint.
CID changes announced inside encrypted QUIC frames cannot be followed passively;
unmatched replies remain inconclusive and are forwarded normally.
Public CIDs, packet headers and byte counts never verify QUIC application
delivery, clear bans, or mark QUIC recovery. A correlated reply is observed once
and stays inconclusive even when large. STUN/Discord retain request/reply
verification. UDP timeout evidence requires an actual caller read wait; paused
consumers own no new probe timer or permit. Caller I/O aborts and elapsed
read/write deadlines neutralize old probes, including when a deadline is cleared
and the socket is reused. The optional read/write outcome callbacks borrow
buffers synchronously and leave the caller's I/O results and ownership intact.
TCP `wsize` is an exact Linux window clamp (an upper bound; the SYN window may
be rounded down for the route's MSS). Configurations the kernel would silently
raise are rejected with the requested and effective values before connect.

Pinned sources and supported adaptations are described in [../../DESYNC2.md](../../DESYNC2.md).
Flowseal blobs have sizes and SHA-256 digests in `blobs/manifest.json`.
MIT notices are in `FLOWSEAL_LICENSE` and `ZAPRET_LICENSE`.
