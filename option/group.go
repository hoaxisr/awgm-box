package option

import "github.com/sagernet/sing/common/json/badoption"

type SelectorOutboundOptions struct {
	Outbounds                 []string `json:"outbounds" reference:"outbound"`
	Default                   string   `json:"default,omitempty" reference:"outbound"`
	InterruptExistConnections bool     `json:"interrupt_exist_connections,omitempty"`
}

type BandwidthTestOptions struct {
	URL      string             `json:"url"`
	MinKbps  int                `json:"min_kbps"`
	MaxBytes int                `json:"max_bytes"`
	Timeout  badoption.Duration `json:"timeout"`
	Interval badoption.Duration `json:"interval"`
}

type URLTestOutboundOptions struct {
	Outbounds                 []string              `json:"outbounds" reference:"outbound"`
	URL                       string                `json:"url,omitempty"`
	Interval                  badoption.Duration    `json:"interval,omitempty"`
	Tolerance                 uint16                `json:"tolerance,omitempty"`
	BandwidthTest             *BandwidthTestOptions `json:"bandwidth_test,omitempty"`
	IdleTimeout               badoption.Duration    `json:"idle_timeout,omitempty"`
	InterruptExistConnections bool                  `json:"interrupt_exist_connections,omitempty"`
}

type FallbackOutboundOptions struct {
	Outbounds                 []string              `json:"outbounds" reference:"outbound"`
	URL                       string                `json:"url,omitempty"`
	Interval                  badoption.Duration    `json:"interval,omitempty"`
	BandwidthTest             *BandwidthTestOptions `json:"bandwidth_test,omitempty"`
	IdleTimeout               badoption.Duration    `json:"idle_timeout,omitempty"`
	InterruptExistConnections bool                  `json:"interrupt_exist_connections,omitempty"`
}
