package main

import (
	"context"
	"fmt"
	"time"
)

func (w *Warp) stopped() bool {
	select {
	case <-w.stop:
		return true
	default:
		return false
	}
}

// Concurrent attempts can replace each other's session for the same WARP
// identity. A handshake or a previous probe is not proof of a working route.
// Avoid resetting a healthy session. Repair a stale one at most once.
func verifyWarpSession(ctx context.Context, probe func(context.Context) error, refresh func() error) error {
	check := func(d time.Duration) error {
		pctx, cancel := context.WithTimeout(ctx, d)
		defer cancel()
		if err := probe(pctx); err != nil {
			return err
		}
		return pctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if check(3*time.Second) == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := refresh(); err != nil {
		return fmt.Errorf("не удалось обновить сеанс WARP: %w", err)
	}
	if err := check(6 * time.Second); err != nil {
		return fmt.Errorf("после обновления сеанса WARP нет ответа: %w", err)
	}
	return nil
}

// Only the service loop may open an identity or own a live device. Cancel
// obsolete work, then join it before starting another attempt with that key.
func (w *Warp) connectCurrent(ctx context.Context, key string, connect func(context.Context) (*warpTunnel, error)) (*warpTunnel, error) {
	attempt, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	joined := make(chan struct{})
	safeGo("Warp.connectCurrent", func() {
		defer close(joined)
		tick := time.NewTicker(500 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-attempt.Done():
				return
			case <-w.stop:
			case <-w.restart:
			case <-tick.C:
				if w.cfgKey() == key && w.wanted() {
					continue
				}
			}
			cancel()
			return
		}
	})
	t, err := connect(attempt)
	close(done)
	<-joined
	if attempt.Err() != nil || w.stopped() || w.cfgKey() != key || !w.wanted() {
		if t != nil {
			t.Close()
		}
		return nil, context.Canceled
	}
	return t, err
}

// Ordinary SOCKS dials must not bypass backoff. Only an explicit restart,
// a network/settings change or shutdown interrupts the delay.
func (w *Warp) waitRetry(ctx context.Context, key string, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-w.stop:
			return false
		case <-w.restart:
			return false
		case <-tick.C:
			if w.cfgKey() != key || !w.wanted() {
				return false
			}
		case <-timer.C:
			return true
		}
	}
}
