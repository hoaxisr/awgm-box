package option

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing/common/json/badoption"
)

// DesyncOptions is an ordered, protocol-filtered program. Dialer and learning
// settings are independent of the packets emitted by its profiles.
type Desync2OutboundOptions struct {
	DialerOptions
	Preset   string                  `json:"preset,omitempty"`
	Profiles []Desync2Profile        `json:"profiles,omitempty"`
	AutoTune *bool                   `json:"auto_tune,omitempty"`
	Adaptive *Desync2AdaptiveOptions `json:"adaptive,omitempty"`
	Socket   *Desync2SocketOptions   `json:"socket,omitempty"`
}

// Socket options are applied before connect, independently of first-flight stages.
type Desync2SocketOptions struct {
	ObserveTTL  bool   `json:"observe_ttl,omitempty"`
	WindowSize  int    `json:"wsize,omitempty"`
	WindowScale *int   `json:"wscale,omitempty"`
	SYNData     string `json:"syndata,omitempty"`
	SYNTTL      int    `json:"syn_ttl,omitempty"`
}

func (o *Desync2SocketOptions) UnmarshalJSON(data []byte) error {
	type socketJSON Desync2SocketOptions
	var decoded socketJSON
	if err := decodeDesync2Object(data, &decoded); err != nil {
		return err
	}
	*o = Desync2SocketOptions(decoded)
	return ValidateDesync2Socket(o)
}

type Desync2Candidate struct {
	Name     string                `json:"name,omitempty"`
	Profiles []Desync2Profile      `json:"profiles"`
	Socket   *Desync2SocketOptions `json:"socket,omitempty"`
}

func (o *Desync2Candidate) UnmarshalJSON(data []byte) error {
	type candidateJSON Desync2Candidate
	var decoded candidateJSON
	if err := decodeDesync2Object(data, &decoded); err != nil {
		return err
	}
	if decoded.Profiles == nil {
		return fmt.Errorf("adaptive program requires profiles (use [] for direct)")
	}
	*o = Desync2Candidate(decoded)
	return nil
}

type Desync2Profile struct {
	Name     string         `json:"name,omitempty"`
	Network  string         `json:"network"`
	Ports    []string       `json:"ports,omitempty"`
	Payload  []string       `json:"payload,omitempty"`
	OutRange string         `json:"out_range,omitempty"`
	Stages   []Desync2Stage `json:"stages"`
}

type Desync2AdaptiveOptions struct {
	MaxAttempts   int                `json:"max_attempts,omitempty"`
	MaxConcurrent int                `json:"max_concurrent,omitempty"`
	MaxEntries    int                `json:"max_entries,omitempty"`
	TTL           badoption.Duration `json:"ttl,omitempty"`
	Timeout       badoption.Duration `json:"timeout,omitempty"`
	MaxBuffer     int                `json:"max_buffer,omitempty"`
	NetworkID     string             `json:"network_id,omitempty"`
	Candidates    []string           `json:"candidates,omitempty"`
	Programs      []Desync2Candidate `json:"programs,omitempty"`
	VerifyBytes   int                `json:"verify_bytes,omitempty"`
	UDP           *bool              `json:"udp,omitempty"`
	QUICFallback  bool               `json:"quic_fallback,omitempty"`
	Relearn       *bool              `json:"relearn,omitempty"`
	present       map[string]json.RawMessage
}

type desync2AdaptiveJSON Desync2AdaptiveOptions

func (a *Desync2AdaptiveOptions) UnmarshalJSON(data []byte) error {
	var value desync2AdaptiveJSON
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&value); err != nil {
		return err
	}
	*a = Desync2AdaptiveOptions(value)
	if err := json.Unmarshal(data, &a.present); err != nil {
		return err
	}
	for key, value := range a.present {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("adaptive %s cannot be null", key)
		}
	}
	return nil
}

type desync2OptionsJSON Desync2OutboundOptions

func decodeDesync2Object(data []byte, target any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("unexpected trailing JSON")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	if fields == nil {
		return fmt.Errorf("desync requires an object")
	}
	for key, raw := range fields {
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return fmt.Errorf("%s cannot be null", key)
		}
	}
	return nil
}

// Preserve explicitly empty programs, which disable packet transformations.
func (o Desync2OutboundOptions) MarshalJSON() ([]byte, error) {
	data, err := json.Marshal(desync2OptionsJSON(o))
	if err != nil {
		return nil, err
	}
	if o.Profiles == nil || len(o.Profiles) > 0 {
		return data, nil
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(data, &fields); err != nil {
		return nil, err
	}
	fields["profiles"] = json.RawMessage("[]")
	return json.Marshal(fields)
}

func (a Desync2AdaptiveOptions) MarshalJSON() ([]byte, error) {
	data, err := json.Marshal(desync2AdaptiveJSON(a))
	if err != nil {
		return nil, err
	}
	if a.Candidates == nil || len(a.Candidates) > 0 {
		return data, nil
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(data, &fields); err != nil {
		return nil, err
	}
	fields["candidates"] = json.RawMessage("[]")
	return json.Marshal(fields)
}

func (o *Desync2OutboundOptions) UnmarshalJSON(data []byte) error {
	var value desync2OptionsJSON
	if err := decodeDesync2Object(data, &value); err != nil {
		return err
	}
	*o = Desync2OutboundOptions(value)
	return nil
}

type desync2ProfileJSON Desync2Profile

func (p *Desync2Profile) UnmarshalJSON(data []byte) error {
	var value desync2ProfileJSON
	if err := decodeDesync2Object(data, &value); err != nil {
		return err
	}
	*p = Desync2Profile(value)
	return nil
}

var desync2Position = regexp.MustCompile(`^(?:-?[0-9]+|(?:sni|host|midsld|sniext|endhost|extlen)(?:[+-][0-9]+)?)$`)
var Desync2Payloads = []string{"all", "tls_client_hello", "http_req", "quic_initial", "stun", "discord_ip_discovery", "unknown"}

func desync2Contains(values []string, value string) bool { return slices.Contains(values, value) }

// NormalizeDesyncOptions resolves a preset exactly once. Explicit profiles replace
// the preset program as a whole; packet modifiers never leak between stages.
func NormalizeDesync2Options(o Desync2OutboundOptions) (Desync2OutboundOptions, error) {
	if err := validateDesync2SocketDialer(o.Socket, o.Detour); err != nil {
		return o, err
	}
	defaultAuto := o.Profiles == nil && (o.Preset == "" || o.Preset == "auto")
	if o.Profiles == nil {
		preset := o.Preset
		if preset == "" {
			preset = "auto"
		}
		profiles, ok := desync2Preset(preset)
		if !ok {
			return o, fmt.Errorf("unknown desync preset %q", preset)
		}
		o.Profiles = profiles
	} else if o.Preset != "" && !slices.Contains(Desync2Presets, o.Preset) {
		return o, fmt.Errorf("unknown desync preset %q", o.Preset)
	}
	if o.AutoTune == nil {
		enabled := defaultAuto
		o.AutoTune = &enabled
	}
	if len(o.Profiles) > 32 {
		return o, fmt.Errorf("desync supports at most 32 profiles")
	}
	for i, p := range o.Profiles {
		if err := ValidateDesync2Profile(p); err != nil {
			return o, fmt.Errorf("profile %d: %w", i+1, err)
		}
	}
	if o.Adaptive != nil && !*o.AutoTune {
		return o, fmt.Errorf("adaptive requires auto_tune=true")
	}
	if *o.AutoTune {
		a := Desync2AdaptiveOptions{}
		if o.Adaptive != nil {
			a = *o.Adaptive
		}
		for key, zero := range map[string]bool{"max_attempts": a.MaxAttempts == 0, "max_concurrent": a.MaxConcurrent == 0, "max_entries": a.MaxEntries == 0, "ttl": a.TTL == 0, "timeout": a.Timeout == 0, "max_buffer": a.MaxBuffer == 0} {
			if _, explicit := a.present[key]; explicit && zero {
				return o, fmt.Errorf("adaptive %s must be positive", key)
			}
		}
		if a.MaxAttempts == 0 {
			a.MaxAttempts = 3
		}
		if a.MaxConcurrent == 0 {
			a.MaxConcurrent = 2
		}
		if a.MaxEntries == 0 {
			a.MaxEntries = 1024
		}
		if a.TTL == 0 {
			a.TTL = badoption.Duration(24 * time.Hour)
		}
		if a.Timeout == 0 {
			a.Timeout = badoption.Duration(10 * time.Second)
		}
		if a.MaxBuffer == 0 {
			a.MaxBuffer = 32768
		}
		if a.VerifyBytes == 0 {
			a.VerifyBytes = 32768
		}
		if a.VerifyBytes < 1024 || a.VerifyBytes > 1048576 {
			return o, fmt.Errorf("adaptive verify_bytes must be 1024..1048576")
		}
		// awgm-box: the QUIC->TCP fallback needs the forkop sing-tun patch
		// (ICMP Port Unreachable for a rejected flow) and a router hook; neither
		// is carried, so a rejected QUIC flow would only time out.
		if a.QUICFallback {
			return o, fmt.Errorf("adaptive quic_fallback is not supported by awgm-box")
		}
		if len(a.Programs) > 32 {
			return o, fmt.Errorf("adaptive supports at most 32 programs")
		}
		for i, program := range a.Programs {
			if program.Profiles == nil {
				return o, fmt.Errorf("adaptive program %d requires profiles (use [] for direct)", i+1)
			}
			if len(program.Name) > 128 || len(program.Profiles) > 32 {
				return o, fmt.Errorf("adaptive program %d exceeds limits", i+1)
			}
			if err := validateDesync2SocketDialer(program.Socket, o.Detour); err != nil {
				return o, fmt.Errorf("adaptive program %d: %w", i+1, err)
			}
			for _, profile := range program.Profiles {
				if err := ValidateDesync2Profile(profile); err != nil {
					return o, fmt.Errorf("adaptive program %d: %w", i+1, err)
				}
			}
		}
		if a.MaxAttempts < 1 || a.MaxAttempts > 8 || a.MaxConcurrent < 1 || a.MaxConcurrent > 16 || a.MaxEntries < 16 || a.MaxEntries > 16384 || time.Duration(a.TTL) < time.Minute || time.Duration(a.TTL) > 7*24*time.Hour || time.Duration(a.Timeout) < time.Second || time.Duration(a.Timeout) > time.Minute || a.MaxBuffer < 512 || a.MaxBuffer > 65536 || len(a.NetworkID) > 256 {
			return o, fmt.Errorf("adaptive limits out of bounds")
		}
		if len(a.Candidates) > 32 {
			return o, fmt.Errorf("adaptive supports at most 32 candidates")
		}
		for _, name := range a.Candidates {
			profiles, known := desync2Preset(name)
			if !known || name == "auto" {
				return o, fmt.Errorf("invalid adaptive candidate %q", name)
			}
			if len(profiles) > 0 && !slices.ContainsFunc(profiles, func(p Desync2Profile) bool { return p.Network == "tcp" }) {
				return o, fmt.Errorf("adaptive candidate %q is UDP-only; use adaptive.programs for UDP profiles", name)
			}
		}
		a.Candidates = slices.Clone(a.Candidates)
		o.Adaptive = &a
	}
	return o, nil
}

func ValidateDesync2Profile(p Desync2Profile) error {
	if len(p.Name) > 128 {
		return fmt.Errorf("profile name exceeds 128 bytes")
	}
	if p.Network != "tcp" && p.Network != "udp" {
		return fmt.Errorf("network must be tcp or udp")
	}
	if len(p.Ports) > 64 {
		return fmt.Errorf("too many port ranges")
	}
	for _, port := range p.Ports {
		if _, _, err := ParseDesync2Ports(port); err != nil {
			return err
		}
	}
	if err := validateDesync2Payloads(p.Payload); err != nil {
		return err
	}
	if p.OutRange != "" {
		if _, _, err := ParseDesync2UDPRange(p.OutRange); err != nil {
			return err
		}
	}
	if p.Network == "tcp" && p.OutRange != "" {
		return fmt.Errorf("out_range is only supported for UDP datagrams")
	}
	if err := ValidateDesync2Chain(p.Stages); err != nil {
		return err
	}
	for i, s := range p.Stages {
		if s.Kind == "tlsrec" && i != 0 {
			return fmt.Errorf("tlsrec must be the first stage")
		}
		if s.Kind == "split" && i != len(p.Stages)-1 {
			return fmt.Errorf("split must be the last stage")
		}
		if (s.Kind == "oob" || s.Kind == "disoob") && i != len(p.Stages)-1 {
			return fmt.Errorf("%s must be the last stage", s.Kind)
		}
		if (s.Kind == "oob" || s.Kind == "disoob") && i > 0 && (i != 1 || p.Stages[0].Kind != "tlsrec") {
			return fmt.Errorf("%s can only follow tlsrec", s.Kind)
		}
		if p.Network == "udp" && s.IPFragment != 0 {
			return fmt.Errorf("ip_fragment requires TCP")
		}
		if p.Network == "udp" && s.Kind != "fake" && s.Kind != "udplen" && s.Kind != "stunpad" {
			return fmt.Errorf("%s requires TCP", s.Kind)
		}
		if p.Network == "tcp" && (s.Kind == "udplen" || s.Kind == "stunpad") {
			return fmt.Errorf("%s requires UDP", s.Kind)
		}
		if p.Network == "udp" && (s.TCPSeq != 0 || s.TCPAck != 0 || s.TCPTS != 0 || s.TCPTSUp || s.TCPMD5 || s.BadSum || s.FlagsSet != "" || s.FlagsUnset != "" || s.IPID != "" || s.TLSMod != "" || s.IPAutoTTL != "" || s.Delay != 0) {
			return fmt.Errorf("TCP packet modifiers are not supported for UDP")
		}
	}
	return nil
}

func validateDesync2SocketDialer(s *Desync2SocketOptions, detour string) error {
	if s != nil && detour != "" {
		return fmt.Errorf("desync socket controls do not support detour; configure them on the outbound that owns the socket")
	}
	return ValidateDesync2Socket(s)
}

func ValidateDesync2Socket(s *Desync2SocketOptions) error {
	if s == nil {
		return nil
	}
	if s.WindowSize < 0 || s.WindowSize > 65535 || s.SYNTTL < 0 || s.SYNTTL > 255 {
		return fmt.Errorf("desync socket numeric parameter outside bounds")
	}
	if s.WindowScale != nil && (*s.WindowScale < 0 || *s.WindowScale > 14) {
		return fmt.Errorf("wscale must be 0..14")
	}
	if s.SYNData != "" && (!ValidDesync2Blob(s.SYNData) || s.SYNData == "reasm_data" || s.SYNData == "udp_opaque" || s.SYNData == "quic_initial" || s.SYNData == "quic_initial_v2") {
		return fmt.Errorf("syndata requires a fixed blob")
	}
	if s.SYNTTL > 0 && s.SYNData == "" {
		return fmt.Errorf("syn_ttl requires syndata")
	}
	size := 0
	switch {
	case s.SYNData == "quic_google2":
		size = 1250
	case strings.HasPrefix(s.SYNData, "hex:"):
		size = (len(s.SYNData) - 4) / 2
	case strings.HasPrefix(s.SYNData, "base64:"):
		decoded, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(s.SYNData, "base64:"))
		if err != nil {
			return err
		}
		size = len(decoded)
	}
	if size > 1200 {
		return fmt.Errorf("syndata exceeds 1200 bytes")
	}
	return nil
}

func validateDesync2Payloads(values []string) error {
	if len(values) > len(Desync2Payloads) {
		return fmt.Errorf("too many payload filters")
	}
	seen := map[string]bool{}
	for _, value := range values {
		if !slices.Contains(Desync2Payloads, value) || seen[value] {
			return fmt.Errorf("invalid or duplicate payload %q", value)
		}
		seen[value] = true
	}
	return nil
}

func ParseDesync2Ports(spec string) (int, int, error) {
	a, b, ok := strings.Cut(spec, "-")
	if !ok {
		b = a
	}
	first, e1 := strconv.Atoi(a)
	last, e2 := strconv.Atoi(b)
	if e1 != nil || e2 != nil || first < 1 || last < first || last > 65535 {
		return 0, 0, fmt.Errorf("invalid port range %q", spec)
	}
	return first, last, nil
}

func ParseDesync2UDPRange(spec string) (int, int, error) {
	if spec == "" {
		return 1, 1, nil
	}
	a, b, ok := strings.Cut(spec, ":")
	first, e1 := strconv.Atoi(a)
	last, e2 := strconv.Atoi(b)
	if !ok || e1 != nil || e2 != nil || first < 1 || last < first || last > 1024 {
		return 0, 0, fmt.Errorf("out_range requires 1 <= start <= end <= 1024")
	}
	return first, last, nil
}

func ParseDesync2Strategy(s string) (Desync2OutboundOptions, error) {
	values := map[string]json.RawMessage{}
	fields := Desync2StrategyFields()
	s = strings.TrimSpace(s)
	if len(s) > 131072 {
		return Desync2OutboundOptions{}, fmt.Errorf("strategy exceeds 128 KiB")
	}
	for s != "" {
		eq := strings.IndexByte(s, '=')
		if eq <= 0 || strings.ContainsAny(s[:eq], " \t\r\n") {
			return Desync2OutboundOptions{}, fmt.Errorf("expected key=value")
		}
		key := s[:eq]
		s = s[eq+1:]
		if _, ok := values[key]; ok {
			return Desync2OutboundOptions{}, fmt.Errorf("duplicate strategy key %q", key)
		}
		field, allowed := fields[key]
		if !allowed {
			return Desync2OutboundOptions{}, fmt.Errorf("%s is not a strategy token", key)
		}
		valueType := field.Type
		for valueType.Kind() == reflect.Pointer {
			valueType = valueType.Elem()
		}
		structured := valueType.Kind() == reflect.Struct || valueType.Kind() == reflect.Map || valueType.Kind() == reflect.Slice || valueType.Kind() == reflect.Array
		if structured && (valueType.Kind() != reflect.Slice || strings.HasPrefix(s, "[")) {
			dec := json.NewDecoder(strings.NewReader(s))
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return Desync2OutboundOptions{}, fmt.Errorf("%s: %w", key, err)
			}
			s = s[dec.InputOffset():]
			if s != "" && !strings.ContainsAny(s[:1], " \r\n\t") {
				return Desync2OutboundOptions{}, fmt.Errorf("expected whitespace after %s JSON", key)
			}
			values[key] = raw
			s = strings.TrimSpace(s)
			continue
		}
		var token string
		if strings.HasPrefix(s, "\"") {
			dec := json.NewDecoder(strings.NewReader(s))
			if err := dec.Decode(&token); err != nil {
				return Desync2OutboundOptions{}, err
			}
			s = s[dec.InputOffset():]
			if s != "" && !strings.ContainsAny(s[:1], " \r\n\t") {
				return Desync2OutboundOptions{}, fmt.Errorf("expected space after quoted value")
			}
		} else {
			end := strings.IndexAny(s, " \t\r\n")
			if end < 0 {
				end = len(s)
			}
			token = s[:end]
			s = s[end:]
		}
		switch {
		case valueType == reflect.TypeFor[badoption.Duration]():
			b, _ := json.Marshal(token)
			values[key] = b
		case valueType.Kind() >= reflect.Int && valueType.Kind() <= reflect.Int64:
			if _, err := strconv.ParseInt(token, 10, valueType.Bits()); err != nil {
				return Desync2OutboundOptions{}, fmt.Errorf("%s must be an integer", key)
			}
			values[key] = json.RawMessage(token)
		case valueType.Kind() >= reflect.Uint && valueType.Kind() <= reflect.Uint64:
			if _, err := strconv.ParseUint(token, 10, valueType.Bits()); err != nil {
				return Desync2OutboundOptions{}, fmt.Errorf("%s must be an unsigned integer", key)
			}
			values[key] = json.RawMessage(token)
		case valueType.Kind() == reflect.Float32 || valueType.Kind() == reflect.Float64:
			if _, err := strconv.ParseFloat(token, valueType.Bits()); err != nil {
				return Desync2OutboundOptions{}, fmt.Errorf("%s must be a number", key)
			}
			values[key] = json.RawMessage(token)
		case valueType.Kind() == reflect.Bool:
			if token != "true" && token != "false" {
				return Desync2OutboundOptions{}, fmt.Errorf("%s must be true or false", key)
			}
			values[key] = json.RawMessage(token)
		case valueType.Kind() == reflect.Slice && valueType.Elem().Kind() == reflect.String:
			b, _ := json.Marshal(strings.Split(token, ","))
			values[key] = b
		default:
			b, _ := json.Marshal(token)
			values[key] = b
		}
		s = strings.TrimSpace(s)
	}
	b, _ := json.Marshal(values)
	var result Desync2OutboundOptions
	err := json.Unmarshal(b, &result)
	return result, err
}

func ExportDesync2Strategy(o Desync2OutboundOptions) (string, error) {
	o.DialerOptions = DialerOptions{}
	data, err := json.Marshal(o)
	return string(data), err
}
