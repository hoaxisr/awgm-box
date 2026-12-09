package option

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/sagernet/sing-box/schema"
)

// DesyncStrategyFields excludes dialer controls owned by the embedding application.
func Desync2StrategyFields() map[string]reflect.StructField {
	fields := make(map[string]reflect.StructField)
	t := reflect.TypeFor[Desync2OutboundOptions]()
	for i := range t.NumField() {
		field := t.Field(i)
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if field.IsExported() && !field.Anonymous && name != "" && name != "-" {
			fields[name] = field
		}
	}
	return fields
}

// DecodeDesyncStrategy accepts only strategy fields, including in JSON input.
// A complete outbound configuration still uses DesyncOptions.UnmarshalJSON.
func DecodeDesync2Strategy(input string) (Desync2OutboundOptions, error) {
	if !strings.HasPrefix(strings.TrimSpace(input), "{") {
		return ParseDesync2Strategy(input)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(input), &fields); err != nil {
		return Desync2OutboundOptions{}, err
	}
	allowed := Desync2StrategyFields()
	for key := range fields {
		if _, ok := allowed[key]; !ok {
			return Desync2OutboundOptions{}, fmt.Errorf("%s is not a strategy parameter", key)
		}
	}
	var options Desync2OutboundOptions
	err := json.Unmarshal([]byte(input), &options)
	return options, err
}

type desync2StrategySchema struct{}

func (desync2StrategySchema) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	full, err := (Desync2OutboundOptions{}).DescribeSchema(builder)
	if err != nil {
		return nil, err
	}
	strategy := schema.StrictObject()
	names := make([]string, 0, len(Desync2StrategyFields()))
	for key := range Desync2StrategyFields() {
		names = append(names, key)
	}
	sort.Strings(names)
	for _, key := range names {
		if node, ok := full.Properties.Get(key); ok {
			strategy.Properties.Put(key, node)
		}
	}
	return strategy, nil
}

// DesyncStrategySchema describes portable field types and bounds. Cross-field
// and platform constraints remain authoritative in NormalizeDesyncOptions/Validate.
func Desync2StrategySchema() (json.RawMessage, error) {
	return schema.Generate(context.Background(), reflect.TypeFor[desync2StrategySchema]())
}

type Desync2PresetDescription struct {
	Name    string                 `json:"name"`
	Title   string                 `json:"title"`
	Options Desync2OutboundOptions `json:"options"`
}

// DesyncPresetDescriptions gives editors the exact defaults for every preset;
// callers never need to know a preset's spelling, count, or implementation.
func Desync2PresetDescriptions() ([]Desync2PresetDescription, error) {
	descriptions := make([]Desync2PresetDescription, 0, len(Desync2Presets))
	for _, name := range Desync2Presets {
		options, err := NormalizeDesync2Options(Desync2OutboundOptions{Preset: name})
		if err != nil {
			return nil, fmt.Errorf("describe preset %s: %w", name, err)
		}
		entry := Desync2PresetDescription{Name: name, Title: name, Options: options}
		descriptions = append(descriptions, entry)
	}
	return descriptions, nil
}

// DesyncProbePresets supplies bounded default candidates for each probe kind.
func Desync2ProbePresets() map[string][]string {
	return map[string][]string{
		"tls":        {"split", "tlsrec", "flowseal-general"},
		"http":       {"split", "tlsrec", "flowseal-general"},
		"http_plain": {"split", "flowseal-general", "flowseal-fake-tls-auto"},
		"quic":       {"flowseal-general", "flowseal-fake-tls-auto"},
	}
}

// DesyncStageParameters lets editors show only arguments accepted by each operation.
// Validation remains authoritative when an explicit program is imported or saved.
func Desync2StageParameters() map[string][]string {
	result := make(map[string][]string, len(desync2ChainKinds))
	t := reflect.TypeFor[Desync2Stage]()
	for _, kind := range desync2ChainKinds {
		for i := range t.NumField() {
			key, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
			if key != "" && desync2StageArgument(kind, key) {
				result[kind] = append(result[kind], key)
			}
		}
	}
	return result
}
