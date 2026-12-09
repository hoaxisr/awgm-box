package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/spf13/cobra"
)

type desync2TTLTrial struct {
	TTL   int                `json:"ttl"`
	Probe desync2ProbeResult `json:"probe"`
}
type desync2TTLReport struct {
	Success            bool              `json:"success"`
	Target             string            `json:"target"`
	MinimumWorkingTTL  int               `json:"minimum_working_ttl,omitempty"`
	EstimatedRouteHops int               `json:"estimated_route_hops,omitempty"`
	Trials             []desync2TTLTrial `json:"trials"`
	Outbound           json.RawMessage   `json:"outbound,omitempty"`
	Note               string            `json:"note"`
}

func newDesync2TTLCommand() *cobra.Command {
	var target, strategy, iface string
	var mark uint32
	var dns []string
	var low, high, attempts int
	var verify int64
	var timeout time.Duration
	cmd := &cobra.Command{Use: "ttl", Short: "Actively compare fake TTL values with transfer verification", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if cmd.Flags().Changed("config") || cmd.Flags().Changed("config-directory") {
			return fmt.Errorf("ttl does not load -c/--config or -C/--config-directory; set --dns-server, --interface and --routing-mark explicitly")
		}
		if low < 1 || high > 32 || low > high || attempts < 1 || attempts > 5 || verify < 1024 || verify > 1048576 || timeout < time.Second || timeout > 15*time.Second {
			return fmt.Errorf("ttl: invalid TTL, attempts, verification or timeout bounds")
		}
		if !strings.HasPrefix(target, "https://") && !strings.HasPrefix(target, "http://") {
			return fmt.Errorf("ttl target must be an HTTP(S) URL serving at least verify-bytes")
		}
		base, err := decodeDesync2Input(strategy)
		if err != nil {
			return err
		}
		off := false
		base.AutoTune = &off
		if cmd.Flags().Changed("interface") {
			base.BindInterface = iface
		}
		if cmd.Flags().Changed("routing-mark") {
			base.RoutingMark = option.FwMark(mark)
		}
		base.Adaptive = nil
		base, err = option.NormalizeDesync2Options(base)
		if err != nil {
			return err
		}
		if base.Socket == nil {
			base.Socket = &option.Desync2SocketOptions{}
		}
		base.Socket.ObserveTTL = true
		report := desync2TTLReport{Target: target, Trials: []desync2TTLTrial{}, Note: "Minimum verified working TTL; route distance is a reverse-path estimate, not proof that a fake expires before the server."}
		ctx := context.WithValue(cmd.Context(), desync2ProbeVerificationKey{}, verify)
		resolveCtx, resolveCancel := context.WithTimeout(ctx, timeout)
		address, err := resolveDesync2SweepTarget(resolveCtx, base, target, "http", dns)
		resolveCancel()
		if err != nil {
			return err
		}
		for ttl := low; ttl <= high; ttl++ {
			candidate := base
			candidate.Profiles = make([]option.Desync2Profile, len(base.Profiles))
			fake := false
			for i, profile := range base.Profiles {
				candidate.Profiles[i] = profile
				candidate.Profiles[i].Stages = append([]option.Desync2Stage(nil), profile.Stages...)
				for j := range candidate.Profiles[i].Stages {
					stage := &candidate.Profiles[i].Stages[j]
					if stage.Kind == "fake" || stage.Kind == "fakedsplit" || stage.Kind == "fakeddisorder" || stage.Kind == "hostfakesplit" {
						stage.IPTTL, stage.IPAutoTTL = ttl, ""
						fake = true
					}
				}
			}
			if !fake {
				return fmt.Errorf("ttl requires a strategy containing fake packets")
			}
			passed := true
			for trial := 0; trial < attempts; trial++ {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				trialCtx, cancel := context.WithTimeout(ctx, timeout)
				result := runDesync2ProbeAt(trialCtx, candidate, target, "http", "", "", verify, dns, address)
				cancel()
				if result.Success && result.FakeSends == 0 {
					result.Success = false
					result.Error = "TTL calibration emitted no TCP fake; check the target, profile filters and stage positions"
					result.ErrorKind = "no_fake_sent"
					result.Stage = "calibration"
					result.Outbound = nil
				}
				report.Trials = append(report.Trials, desync2TTLTrial{TTL: ttl, Probe: result})
				report.EstimatedRouteHops = max(report.EstimatedRouteHops, result.EstimatedRouteHops)
				passed = passed && result.Success && result.Verified && result.FakeSends > 0
			}
			if passed {
				report.Success = true
				report.MinimumWorkingTTL = ttl
				report.Outbound = desync2ProbeOutbound(candidate)
				break
			}
		}
		if err := writeDesync2JSON(cmd, report); err != nil {
			return err
		}
		if !report.Success {
			return errDesync2ProbeFailed
		}
		return nil
	}}
	cmd.Flags().StringVar(&target, "target", "", "HTTP(S) verification resource")
	cmd.Flags().StringVar(&iface, "interface", "", "bind verification and DNS sockets to interface")
	cmd.Flags().Uint32Var(&mark, "routing-mark", 0, "bypass routing mark")
	cmd.Flags().StringVar(&strategy, "strategy", "preset=fake-autottl", "fixed strategy to calibrate")
	cmd.Flags().IntVar(&low, "min-ttl", 2, "first fake TTL")
	cmd.Flags().IntVar(&high, "max-ttl", 10, "last fake TTL")
	cmd.Flags().IntVar(&attempts, "attempts", 2, "verification trials per TTL")
	cmd.Flags().Int64Var(&verify, "verify-bytes", 32768, "minimum verified body bytes")
	cmd.Flags().DurationVar(&timeout, "timeout", 10*time.Second, "deadline per trial")
	cmd.Flags().StringArrayVar(&dns, "dns-server", nil, "direct DNS URI")
	_ = cmd.MarkFlagRequired("target")
	return cmd
}
