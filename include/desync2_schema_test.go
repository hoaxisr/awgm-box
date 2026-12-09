package include

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/schema"
)

func TestDesync2SchemaRegistered(t *testing.T) {
	content, err := schema.Generate(Context(context.Background()), reflect.TypeFor[option.Options]())
	if err != nil {
		t.Fatal(err)
	}
	var root schema.Node
	if err = json.Unmarshal(content, &root); err != nil {
		t.Fatal(err)
	}
	outbound, ok := root.Defs.Get("Outbound")
	if !ok {
		t.Fatal("missing outbound schema")
	}
	found := false
	variants := append([]*schema.Node(nil), outbound.OneOf...)
	for len(variants) > 0 {
		variant := variants[0]
		variants = variants[1:]
		if variant.Properties == nil {
			variants = append(variants, variant.OneOf...)
			continue
		}
		kind, ok := variant.Properties.Get("type")
		if !ok || kind.Const != "desync2" {
			continue
		}
		found = true
		preset, ok := variant.Properties.Get("preset")
		if !ok || len(preset.Enum) != len(option.Desync2Presets) {
			t.Fatal("desync2 preset enum missing")
		}
		profiles, ok := variant.Properties.Get("profiles")
		if !ok || profiles.Type != "array" {
			t.Fatal("desync2 profiles schema missing")
		}
		for _, key := range []string{"mode", "fooling", "split_pos", "tlsrec_first", "chain"} {
			if _, exists := variant.Properties.Get(key); exists {
				t.Fatalf("obsolete option %s exposed", key)
			}
		}
		if _, ok = variant.Properties.Get("routing_mark"); !ok {
			t.Fatal("desync2 dialer schema missing")
		}
		for _, key := range []string{"SocketControl", "SocketControlOwnsBind"} {
			if _, ok = variant.Properties.Get(key); ok {
				t.Fatalf("internal socket option %s exposed in schema", key)
			}
		}
	}
	if !found {
		t.Fatal("desync2 not registered in schema")
	}
}
