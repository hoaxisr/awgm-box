package desync2

import (
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
)

func TestValidateExplicitAdaptiveProgramsByPlatform(t *testing.T) {
	for _, tc := range []struct {
		name, platform string
		program        option.Desync2Candidate
	}{
		{name: "socket on Darwin", platform: "darwin", program: option.Desync2Candidate{Profiles: []option.Desync2Profile{}, Socket: &option.Desync2SocketOptions{WindowSize: 4096}}},
		{name: "raw TCP on Darwin", platform: "darwin", program: option.Desync2Candidate{Profiles: []option.Desync2Profile{{Network: "tcp", Stages: []option.Desync2Stage{{Kind: "disoob", Pos: "1"}}}}}},
		{name: "OOB on Windows", platform: "windows", program: option.Desync2Candidate{Profiles: []option.Desync2Profile{{Network: "tcp", Stages: []option.Desync2Stage{{Kind: "oob", Pos: "1"}}}}}},
		{name: "UDP extension on Darwin", platform: "darwin", program: option.Desync2Candidate{Profiles: []option.Desync2Profile{{Network: "udp", Stages: []option.Desync2Stage{{Kind: "fake", Blob: "stun", IPv6Ext: "hopbyhop"}}}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := option.Desync2OutboundOptions{Profiles: []option.Desync2Profile{}, Adaptive: &option.Desync2AdaptiveOptions{Programs: []option.Desync2Candidate{tc.program}}}
			if err := validatePlatform(o, tc.platform); err == nil || !strings.Contains(err.Error(), "adaptive program 1") {
				t.Fatalf("explicit unsupported program needs an identifying error, got %v", err)
			}
			if err := validatePlatform(o, "linux"); err != nil {
				t.Fatalf("supported explicit program rejected: %v", err)
			}
		})
	}
}

func TestValidateUDPTTLPlatform(t *testing.T) {
	for _, platform := range []string{"linux", "darwin", "windows", "freebsd"} {
		t.Run(platform, func(t *testing.T) {
			for _, ttl := range []int{0, 3} {
				o := option.Desync2OutboundOptions{Profiles: []option.Desync2Profile{{Network: "udp", Stages: []option.Desync2Stage{{Kind: "fake", Blob: "udp_opaque", IPTTL: ttl}}}}}
				err := validatePlatform(o, platform)
				unsupported := ttl != 0 && platform != "linux" && platform != "darwin"
				if (err != nil) != unsupported {
					t.Fatalf("TTL=%d: err=%v, unsupported=%v", ttl, err, unsupported)
				}
			}
		})
	}
}
