package group

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
)

// Each group owns its samples: thresholds and test files may differ. The
// snapshot records the concrete path through each tested member.
type bandwidthTest struct {
	options option.BandwidthTestOptions
	logger  log.Logger
	samples atomic.Pointer[bandwidthSnapshot]
	cursor  int
	ready   chan struct{}
	cancel  context.CancelFunc
	done    chan struct{}
}

func newBandwidthTest(options *option.BandwidthTestOptions, logger log.Logger) (*bandwidthTest, error) {
	if options == nil {
		return nil, nil
	}
	u, err := url.Parse(options.URL)
	switch {
	case err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil:
		return nil, fmt.Errorf("bandwidth_test.url must be an HTTP(S) file URL without credentials")
	case options.MinKbps < 1:
		return nil, fmt.Errorf("bandwidth_test.min_kbps must be positive")
	case options.MaxBytes < 16384 || options.MaxBytes > 4194304:
		return nil, fmt.Errorf("bandwidth_test.max_bytes must be between 16384 and 4194304")
	case time.Duration(options.Timeout) < time.Second || time.Duration(options.Timeout) > time.Minute:
		return nil, fmt.Errorf("bandwidth_test.timeout must be between 1s and 1m")
	case time.Duration(options.Interval) < 30*time.Second || time.Duration(options.Interval) > 24*time.Hour:
		return nil, fmt.Errorf("bandwidth_test.interval must be between 30s and 24h")
	}
	return &bandwidthTest{options: *options, logger: logger, ready: make(chan struct{}, 1), done: make(chan struct{})}, nil
}

type bandwidthPriority int

const (
	bandwidthFailed bandwidthPriority = iota
	bandwidthUnknown
	bandwidthPassed
)

type bandwidthSample struct {
	leaf     string
	priority bandwidthPriority
}

type bandwidthSnapshot map[string]bandwidthSample

func (s bandwidthSnapshot) priority(member, leaf string) bandwidthPriority {
	if sample, ok := s[member]; ok && sample.leaf == leaf {
		return sample.priority
	}
	return bandwidthUnknown
}

func (b *bandwidthTest) snapshot() bandwidthSnapshot {
	if b != nil {
		if samples := b.samples.Load(); samples != nil {
			return *samples
		}
	}
	return nil
}

func (b *bandwidthTest) latencyReady() {
	select {
	case b.ready <- struct{}{}:
	default:
	}
}

func (b *bandwidthTest) start(parent context.Context, members []adapter.Outbound, history *urltest.HistoryStorage, current func() adapter.Outbound, active func(initial bool) bool, update func()) {
	ctx, cancel := context.WithCancel(parent)
	b.cancel = cancel
	go func() {
		defer close(b.done)
		select {
		case <-ctx.Done():
			return
		case <-b.ready:
		}
		for initial := true; ; initial = false {
			if ctx.Err() != nil {
				return
			}
			if active(initial) && b.round(ctx, members, history, current()) {
				update()
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(b.options.Interval)):
			}
		}
	}()
}

func (b *bandwidthTest) stop() {
	if b.cancel != nil {
		b.cancel()
		<-b.done
	}
}

func (b *bandwidthTest) round(ctx context.Context, members []adapter.Outbound, history *urltest.HistoryStorage, current adapter.Outbound) bool {
	samples := b.snapshot()
	changed := false
	// Readers keep the published snapshot until a round changes a priority or path.
	writable := func() bandwidthSnapshot {
		if !changed {
			next := make(bandwidthSnapshot, len(samples))
			maps.Copy(next, samples)
			samples = next
			changed = true
		}
		return samples
	}
	probe := func(member adapter.Outbound) bool {
		detour := realOutbound(member, N.NetworkTCP)
		if detour == nil || !slices.Contains(detour.Network(), N.NetworkTCP) || history.LoadURLTestHistory(detour.Tag()) == nil {
			if _, ok := samples[member.Tag()]; ok {
				delete(writable(), member.Tag())
			}
			return false
		}
		tag := detour.Tag()
		rate, err := b.measure(ctx, detour)
		priority := bandwidthFailed
		if err == nil {
			b.logger.Debug("outbound ", tag, " download: ", rate, " kbit/s")
			if rate >= int64(b.options.MinKbps) {
				priority = bandwidthPassed
			}
		} else if ctx.Err() == nil {
			b.logger.Debug("outbound ", tag, " download test failed: ", err)
		}
		sample := bandwidthSample{leaf: tag, priority: priority}
		if previous, ok := samples[member.Tag()]; !ok || previous != sample {
			writable()[member.Tag()] = sample
		}
		return true
	}
	if current != nil {
		probe(current)
	}
	// Probe at most two alternatives per interval. Rotate even if a large
	// subscription keeps the same low-latency member selected for days.
	for scanned, tested := 0, 0; scanned < len(members) && tested < 2 && ctx.Err() == nil; scanned++ {
		member := members[b.cursor]
		b.cursor = (b.cursor + 1) % len(members)
		if member != current && probe(member) {
			tested++
		}
	}
	if ctx.Err() != nil || !changed {
		return false
	}
	b.samples.Store(&samples)
	return true
}

func (b *bandwidthTest) measure(ctx context.Context, detour adapter.Outbound) (int64, error) {
	return urltest.Download(ctx, detour, b.options.URL, b.options.MaxBytes, time.Duration(b.options.Timeout))
}
