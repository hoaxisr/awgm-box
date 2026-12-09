package desync2

import (
	"context"

	"github.com/sagernet/sing-box/option"
)

type attemptObserverKey struct{}

// WithAttemptObserver reports the effective strategy before each TCP or UDP dial,
// including Adaptive TCP retries. The observer must return promptly. It is intended
// for isolated diagnostics and does not change learning or retry decisions.
func WithAttemptObserver(ctx context.Context, observer func(string, option.Desync2OutboundOptions)) context.Context {
	return context.WithValue(ctx, attemptObserverKey{}, observer)
}

func reportAttempt(ctx context.Context, options option.Desync2OutboundOptions) {
	if observer, ok := ctx.Value(attemptObserverKey{}).(func(string, option.Desync2OutboundOptions)); ok && observer != nil {
		observer(strategyID(options), cloneDesyncOptions(options))
	}
}
