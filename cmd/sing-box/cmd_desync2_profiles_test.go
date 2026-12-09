package main

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/sagernet/sing-box/option"
)

func TestDesync2CLIProfiles(t *testing.T) {
	for _, name := range append([]string{""}, option.Desync2Presets...) {
		t.Run(name, func(t *testing.T) {
			cmd := newDesync2Command()
			var out bytes.Buffer
			cmd.SetOut(&out)
			args := []string{"profiles"}
			if name != "" {
				args = append(args, name)
			}
			cmd.SetArgs(args)
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			if name == "" {
				var descriptions []option.Desync2PresetDescription
				if err := json.Unmarshal(out.Bytes(), &descriptions); err != nil || len(descriptions) != len(option.Desync2Presets) {
					t.Fatal("incomplete presets")
				}
			} else {
				var profiles []option.Desync2Profile
				if err := json.Unmarshal(out.Bytes(), &profiles); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	for _, name := range []string{"1", "zapret-21", "unknown"} {
		cmd := newDesync2Command()
		cmd.SetArgs([]string{"profiles", name})
		if err := cmd.Execute(); err == nil {
			t.Fatal("invalid preset accepted")
		}
	}
}

func TestDesync2CLIDescription(t *testing.T) {
	cmd := newDesync2Command()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"describe"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var description struct {
		Version int                               `json:"version"`
		Presets []option.Desync2PresetDescription `json:"presets"`
	}
	if err := json.Unmarshal(out.Bytes(), &description); err != nil {
		t.Fatal(err)
	}
	if description.Version != 2 || len(description.Presets) != len(option.Desync2Presets) {
		t.Fatal("editor description does not cover the advertised presets")
	}
}
