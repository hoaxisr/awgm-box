package main

import (
	"encoding/json"
	"fmt"
	"io"

	engine "github.com/sagernet/sing-box/common/desync2"
	"github.com/sagernet/sing-box/option"
	desync2 "github.com/sagernet/sing-box/protocol/desync2"
	"github.com/spf13/cobra"
)

func init() { mainCommand.AddCommand(newDesync2Command()) }
func writeDesync2JSON(cmd *cobra.Command, value any) error {
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}
func readDesync2Input(cmd *cobra.Command, args []string) (string, error) {
	if len(args) > 0 {
		return args[0], nil
	}
	data, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 131073))
	if len(data) > 131072 {
		return "", fmt.Errorf("input exceeds 128 KiB")
	}
	return string(data), err
}
func decodeDesync2Input(input string) (option.Desync2OutboundOptions, error) {
	return option.DecodeDesync2Strategy(input)
}
func newDesync2Command() *cobra.Command {
	root := &cobra.Command{Use: "desync2", Short: "Validate, convert and probe desync2 programs", SilenceUsage: true}
	root.AddCommand(&cobra.Command{Use: "capabilities", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		capabilities := desync2.Capabilities()
		capabilities["protocols"] = desync2ProbeProtocols()
		capabilities["limits"] = map[string]any{"max_bytes": 1048576, "timeout": "1s..15s", "attempts": 1, "adaptive_max_attempts": 8, "sweep_max_attempts": 5, "max_candidates": 32, "verify_bytes": "0..1048576", "ttl_range": "1..32"}
		capabilities["probe_modes"] = []string{"single", "adaptive", "sweep", "transfer", "ttl"}
		return writeDesync2JSON(cmd, capabilities)
	}})
	for _, verb := range []string{"import", "export", "check"} {
		root.AddCommand(&cobra.Command{Use: verb + " [strategy-or-json]", Args: cobra.MaximumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			input, err := readDesync2Input(cmd, args)
			if err != nil {
				return err
			}
			o, err := decodeDesync2Input(input)
			if err != nil {
				return err
			}
			if verb == "import" {
				return writeDesync2JSON(cmd, o)
			}
			o, err = option.NormalizeDesync2Options(o)
			if err != nil {
				return err
			}
			if verb == "check" {
				if err = engine.Validate(o); err != nil {
					return err
				}
			}
			if verb == "export" {
				s, err := option.ExportDesync2Strategy(o)
				if err == nil {
					_, err = fmt.Fprintln(cmd.OutOrStdout(), s)
				}
				return err
			}
			return writeDesync2JSON(cmd, o)
		}})
	}
	root.AddCommand(newDesync2ProbeCommand(), newDesync2TTLCommand())
	addDesync2ControlCommands(root)
	root.AddCommand(&cobra.Command{
		Use: "describe", Short: "Describe preset defaults for strategy editors", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			presets, err := option.Desync2PresetDescriptions()
			if err != nil {
				return err
			}
			return writeDesync2JSON(cmd, map[string]any{"version": 2, "presets": presets})
		},
	})
	root.AddCommand(&cobra.Command{Use: "profiles [preset]", Short: "Inspect built-in programs", Args: cobra.MaximumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			descriptions, err := option.Desync2PresetDescriptions()
			if err != nil {
				return err
			}
			return writeDesync2JSON(cmd, descriptions)
		}
		off := false
		o, err := option.NormalizeDesync2Options(option.Desync2OutboundOptions{Preset: args[0], AutoTune: &off})
		if err != nil {
			return err
		}
		return writeDesync2JSON(cmd, o.Profiles)
	}})
	return root
}
