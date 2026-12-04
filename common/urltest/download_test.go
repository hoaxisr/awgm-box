package urltest

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type blockedDownloadDialer struct {
	N.Dialer
	started chan struct{}
}

func (d blockedDownloadDialer) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	close(d.started)
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestDownloadWaitsForLink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := func(ctx context.Context, timeout time.Duration) (<-chan struct{}, <-chan error) {
			dialer := blockedDownloadDialer{started: make(chan struct{})}
			done := make(chan error, 1)
			go func() {
				_, err := Download(ctx, dialer, "http://sample.invalid/file", 1024, timeout)
				done <- err
			}()
			return dialer.started, done
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first, firstDone := start(ctx, time.Minute)
		<-first

		waiter, cancelWaiter := context.WithCancel(t.Context())
		pending, pendingDone := start(waiter, time.Second)
		synctest.Wait()
		cancelWaiter()
		if err := <-pendingDone; !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled waiter: %v", err)
		}
		select {
		case <-pending:
			t.Fatal("cancelled waiter opened a connection")
		default:
		}

		next, nextDone := start(t.Context(), time.Second)
		time.Sleep(2 * time.Second)
		select {
		case <-next:
			t.Fatal("two downloads used the link at once")
		default:
		}
		cancel()
		if err := <-firstDone; !errors.Is(err, context.Canceled) {
			t.Fatalf("active download: %v", err)
		}
		<-next
		if err := <-nextDone; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("next download: %v", err)
		}
	})
}
