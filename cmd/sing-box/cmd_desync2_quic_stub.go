//go:build !with_quic

package main

import (
	"context"
	"fmt"
	"github.com/sagernet/sing-box/adapter"
)

func desync2ProbeProtocols() []string        { return []string{"tls", "http"} }
func desync2ProtocolAvailable(p string) bool { return p == "tls" || p == "http" }
func probeDesync2QUIC(context.Context, adapter.Outbound, string, string, *desync2ProbeResult) error {
	return fmt.Errorf("QUIC probe requires with_quic build")
}
