package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func lifecycleWarp(t *testing.T) *Warp {
	t.Helper()
	a := testApp(t)
	setCfg(a, func(c *Config) {
		c.Warp.Enabled = true
		c.Warp.Engine = "builtin"
	})
	a.warp.Want()
	return a.warp
}

func TestWarpSessionVerification(t *testing.T) {
	failure := errors.New("test: no traffic")
	for _, tc := range []struct {
		name                    string
		failProbes              int
		refreshErr              error
		wantChecks, wantRefresh int
		wantErr                 bool
	}{
		{"healthy", 0, nil, 1, 0, false},
		{"replaced by another session", 1, nil, 2, 1, false},
		{"refresh failed", 1, failure, 1, 1, true},
		{"still broken", 2, nil, 2, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checks, refreshes := 0, 0
			err := verifyWarpSession(t.Context(), func(ctx context.Context) error {
				if _, ok := ctx.Deadline(); !ok {
					t.Fatal("probe without deadline")
				}
				checks++
				if checks <= tc.failProbes {
					return failure
				}
				return nil
			}, func() error { refreshes++; return tc.refreshErr })
			if checks != tc.wantChecks || refreshes != tc.wantRefresh || (err != nil) != tc.wantErr {
				t.Fatalf("probes=%d renewals=%d error=%v", checks, refreshes, err)
			}
		})
	}
}

func TestWarpVerificationCanceledDuringProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := verifyWarpSession(ctx, func(context.Context) error { cancel(); return nil }, func() error {
		t.Fatal("canceled attempt renewed the session")
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled winner accepted: %v", err)
	}
}

func TestWarpBackoffAndExplicitRestart(t *testing.T) {
	w := lifecycleWarp(t)
	w.setState("error", "test failure")
	if _, err := w.wait(t.Context(), time.Second); err == nil || !strings.Contains(err.Error(), "test failure") {
		t.Fatalf("missing current error: %v", err)
	}
	key := w.cfgKey()
	w.Want()
	if !w.waitRetry(t.Context(), key, 5*time.Millisecond) {
		t.Fatal("ordinary demand bypassed backoff")
	}
	w.Reconnect()
	w.Reconnect()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if w.waitRetry(ctx, key, time.Minute) || ctx.Err() != nil {
		t.Fatal("restart did not interrupt backoff")
	}
	if len(w.restart) != 0 {
		t.Fatal("duplicate restart not coalesced")
	}
	if got := w.view()["state"]; got != "connecting" {
		t.Fatalf("stale state %v", got)
	}
}

func TestWarpReconnectCancelsRegistration(t *testing.T) {
	w := lifecycleWarp(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	calls := 0
	client := &http.Client{Timeout: time.Second, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		w.Reconnect()
		<-r.Context().Done()
		return nil, r.Context().Err()
	})}
	_, err := w.connectCurrent(ctx, w.cfgKey(), func(attempt context.Context) (*warpTunnel, error) {
		_, e := warpRegister(attempt, []*http.Client{client, client})
		if attempt.Err() == nil || !errors.Is(e, context.Canceled) {
			t.Errorf("registration not canceled: %v", e)
		}
		return nil, e
	})
	if calls != 1 || !errors.Is(err, context.Canceled) || ctx.Err() != nil {
		t.Fatalf("calls=%d attempt=%v parent=%v", calls, err, ctx.Err())
	}
}

func TestWarpSettingsInvalidateAttempt(t *testing.T) {
	w := lifecycleWarp(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	_, err := w.connectCurrent(ctx, w.cfgKey(), func(attempt context.Context) (*warpTunnel, error) {
		setCfg(w.app, func(c *Config) { c.Warp.Mask = "bwg" })
		<-attempt.Done()
		return nil, errors.New("old settings")
	})
	if !errors.Is(err, context.Canceled) || ctx.Err() != nil {
		t.Fatalf("obsolete attempt error: %v, parent: %v", err, ctx.Err())
	}
}

func TestWarpWaitersAndShutdown(t *testing.T) {
	w := lifecycleWarp(t)
	w.setState("connecting", "test")
	const n = 64
	results := make(chan error, n)
	tunnel := &warpTunnel{ep: "test"}
	defer w.cur.Store(nil) // fake device has no WireGuard backend
	for range n {
		go func() {
			got, err := w.wait(t.Context(), time.Second)
			if err == nil && got != tunnel {
				err = errors.New("unexpected tunnel")
			}
			results <- err
		}()
	}
	if !w.up(tunnel) {
		t.Fatal("ready tunnel rejected")
	}
	for range n {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	w.cur.Store(nil)
	w.setState("connecting", "test")
	go func() { _, err := w.wait(t.Context(), time.Second); results <- err }()
	w.Close()
	w.Close()
	if err := <-results; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("shutdown: %v", err)
	}
	if w.up(tunnel) || w.connected() || w.Addr() != "" {
		t.Fatal("late result revived closed service")
	}
}

func TestWarpPsiStartupBudget(t *testing.T) {
	w := lifecycleWarp(t)
	p := w.app.psi
	s, _ := strategyByID("via-warp")
	setCfg(w.app, func(c *Config) { c.Psiphon.Preset = PresetBalanced; c.Psiphon.Strategies = []string{s.ID} })
	budget := func(timeout int) int {
		cfg := p.configFor(s, timeout)
		if cfg.EstablishTunnelTimeoutSeconds == nil {
			t.Fatal("no timeout")
		}
		return *cfg.EstablishTunnelTimeoutSeconds
	}
	cold := budget(0)
	w.cur.Store(&warpTunnel{})
	defer w.cur.Store(nil)
	warm := budget(0)
	w.cur.Store(nil)
	if cold != warm+int(warpReadyTimeout/time.Second) {
		t.Fatalf("cold=%d warm=%d", cold, warm)
	}
	setCfg(w.app, func(c *Config) { c.Warp.Engine = "socks"; c.Warp.Socks = "127.0.0.1:12345" })
	if got := budget(0); got != warm {
		t.Fatalf("external proxy got startup allowance: %d", got)
	}
}

func TestWarpPsiNoSilentDirectFallback(t *testing.T) {
	w := lifecycleWarp(t)
	setCfg(w.app, func(c *Config) { c.Warp.Socks = "127.0.0.1:12345" })
	w.Close()
	s, _ := strategyByID("via-warp")
	if _, err := w.app.psi.attemptOnce(t.Context(), s, 35); err == nil || !strings.Contains(err.Error(), "SOCKS5") {
		t.Fatalf("unavailable built-in port must abort via-warp: %v", err)
	}
}
