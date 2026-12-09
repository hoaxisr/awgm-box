package option

// Pinned strategy sources. The profiles adapt transport/payload selection to a
// routed outbound; hostlists and IP sets belong in sing-box routing rules.
const Desync2FlowsealCommit = "7c8937de28e0cf6534e565f2ee3820450018e7f0"
const Desync2ZapretCommit = "4d635a68095c1828ce715d5a595ffcb4a1671ad7"

var Desync2Presets = []string{
	"auto", "none", "split", "tlsrec", "flowseal-general", "flowseal-youtube", "flowseal-simple", "flowseal-fake-tls-auto",
	"fake-md5", "fake-autottl", "fake-tlsrec", "seven-disorder", "hostfake-md5", "sni-delete", "oob", "disoob", "ipfrag", "ipv6-hbh", "ipv6-destopt",
	"fake-md5-badack", "fake-badack", "fake-badsum", "fake-noack", "fake-finrst", "split-overlap", "stun-padding",
}

func desync2Preset(name string) ([]Desync2Profile, bool) {
	tcp := func(stages ...Desync2Stage) Desync2Profile {
		return Desync2Profile{Network: "tcp", Payload: []string{"tls_client_hello", "http_req"}, Stages: stages}
	}
	switch name {
	case "fake-md5", "fake-autottl", "fake-tlsrec", "sni-delete", "ipfrag", "ipv6-hbh", "ipv6-destopt",
		"fake-md5-badack", "fake-badack", "fake-badsum", "fake-noack", "fake-finrst":
		fake := Desync2Stage{Kind: "fake", Blob: "reasm_data", TLSMod: "rnd,sni=www.google.com", TCPMD5: true}
		switch name {
		case "fake-md5-badack":
			fake.TCPAck = -66000
		case "fake-badack":
			fake.TCPMD5, fake.TCPAck = false, -66000
		case "fake-badsum":
			fake.TCPMD5, fake.BadSum = false, true
		case "fake-noack":
			fake.FlagsUnset = "ACK"
		case "fake-finrst":
			fake.FlagsSet, fake.TCPAck = "FIN,RST", -66000
		case "fake-autottl":
			fake.TCPMD5, fake.IPTTL, fake.IPAutoTTL = false, 3, "-1,2-10"
		case "sni-delete":
			fake.TLSMod = "rnd,sni_del"
		case "ipfrag":
			fake.IPFragment = 48
		case "ipv6-hbh":
			fake.IPv6Ext = "hopbyhop2"
		case "ipv6-destopt":
			fake.IPv6Ext = "destopt2"
		}
		stages := []Desync2Stage{fake, {Kind: "multidisorder", Pos: "1,midsld"}}
		if name == "fake-tlsrec" {
			stages = append([]Desync2Stage{{Kind: "tlsrec", Pos: "midsld"}}, stages...)
		}
		return []Desync2Profile{{Network: "tcp", Payload: []string{"tls_client_hello"}, Stages: stages}}, true
	case "split-overlap":
		return []Desync2Profile{tcp(Desync2Stage{
			Kind: "multisplit", Pos: "1,midsld", SeqOvl: 8, SeqOvlPattern: "tls_google",
		})}, true
	case "stun-padding":
		return []Desync2Profile{{Network: "udp", Payload: []string{"stun"}, Stages: []Desync2Stage{{Kind: "stunpad", Increment: 32}}}}, true
	case "seven-disorder":
		return []Desync2Profile{tcp(Desync2Stage{Kind: "multidisorder", Pos: "1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1"})}, true
	case "hostfake-md5":
		return []Desync2Profile{tcp(Desync2Stage{Kind: "hostfakesplit", Host: "www.google.com", TCPMD5: true, TCPAck: -66000})}, true
	case "oob", "disoob":
		return []Desync2Profile{tcp(Desync2Stage{Kind: name, Pos: "midsld"})}, true
	case "none":
		return []Desync2Profile{}, true
	case "auto", "split":
		return []Desync2Profile{tcp(Desync2Stage{Kind: "split", Pos: "1,midsld"})}, true
	case "tlsrec":
		return []Desync2Profile{{Network: "tcp", Payload: []string{"tls_client_hello"}, Stages: []Desync2Stage{{Kind: "tlsrec", Pos: "midsld"}}}}, true
	case "flowseal-general":
		return []Desync2Profile{
			{Name: "QUIC", Network: "udp", Ports: []string{"443"}, Payload: []string{"quic_initial"}, Stages: []Desync2Stage{{Kind: "fake", Blob: "quic_google", Repeats: 6}}},
			{Name: "Discord Voice", Network: "udp", Ports: []string{"19294-19344", "50000-50100"}, Payload: []string{"discord_ip_discovery", "stun"}, Stages: []Desync2Stage{{Kind: "fake", Blob: "discord", Repeats: 6}}},
			{Name: "TLS", Network: "tcp", Payload: []string{"tls_client_hello"}, Stages: []Desync2Stage{{Kind: "multisplit", Pos: "1", SeqOvl: 568, SeqOvlPattern: "tls_4pda"}}},
			{Name: "HTTP", Network: "tcp", Payload: []string{"http_req"}, Stages: []Desync2Stage{{Kind: "multisplit", Pos: "1", SeqOvl: 568, SeqOvlPattern: "tls_4pda"}}},
		}, true
	case "flowseal-youtube":
		profiles, _ := desync2Preset("flowseal-general")
		profiles[2] = Desync2Profile{Name: "YouTube TLS", Network: "tcp", Payload: []string{"tls_client_hello"}, Stages: []Desync2Stage{{Kind: "multisplit", Pos: "1", SeqOvl: 681, SeqOvlPattern: "tls_google", IPID: "zero"}}}
		return profiles, true
	case "flowseal-simple":
		return []Desync2Profile{
			{Name: "QUIC", Network: "udp", Ports: []string{"443"}, Payload: []string{"quic_initial"}, Stages: []Desync2Stage{{Kind: "fake", Blob: "quic_google", Repeats: 6}}},
			{Name: "Discord Voice", Network: "udp", Ports: []string{"19294-19344", "50000-50100"}, Payload: []string{"discord_ip_discovery", "stun"}, Stages: []Desync2Stage{{Kind: "fake", Blob: "discord", Repeats: 6}}},
			tcp(Desync2Stage{Kind: "fake", Blob: "tls_google", Payload: []string{"tls_client_hello"}, TCPTS: -600000, Repeats: 6}, Desync2Stage{Kind: "fake", Blob: "tls_sferum", Payload: []string{"http_req"}, TCPTS: -600000, Repeats: 6}),
		}, true
	case "flowseal-fake-tls-auto":
		return []Desync2Profile{
			{Name: "QUIC", Network: "udp", Ports: []string{"443"}, Payload: []string{"quic_initial"}, Stages: []Desync2Stage{{Kind: "fake", Blob: "quic_google2", Repeats: 2}, {Kind: "fake", Blob: "quic_google3"}, {Kind: "udplen", Increment: 32, Min: 1200, Max: 1300, Pattern: "zero4"}}},
			{Name: "Discord Voice", Network: "udp", Ports: []string{"19294-19344", "50000-50100"}, Payload: []string{"discord_ip_discovery", "stun"}, Stages: []Desync2Stage{{Kind: "fake", Blob: "discord", Repeats: 6}, {Kind: "fake", Blob: "quic_google2", Repeats: 3}}},
			tcp(Desync2Stage{Kind: "fake", Blob: "zero4", Payload: []string{"tls_client_hello"}, TCPSeq: -10000, TCPAck: -66000, Repeats: 11}, Desync2Stage{Kind: "fake", Blob: "fake_default_tls", TLSMod: "rnd,dupsid,sni=www.google.com", Payload: []string{"tls_client_hello"}, TCPSeq: -10000, TCPAck: -66000, Repeats: 11}, Desync2Stage{Kind: "fake", Blob: "tls_sferum", Payload: []string{"http_req"}, TCPSeq: -10000, TCPAck: -66000, Repeats: 11}, Desync2Stage{Kind: "multidisorder", Pos: "1,midsld"}),
		}, true
	}
	return nil, false
}
