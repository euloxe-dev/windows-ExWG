//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"nexusclient/internal/profiles"
	"nexusclient/internal/routing"
	"nexusclient/internal/tunnel"
)

func TestEvaluateTunnelHealthNeedsThreeLocalReadErrors(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	readErr := errors.New("uapi unavailable")
	if hard, suspect := evaluateTunnelHealth(tunnelHealthInput{
		Now: now, ReadFailures: 2, ReadErr: readErr, ConnectedFor: time.Minute,
	}); hard != nil || suspect != "" {
		t.Fatalf("two local read errors must be tolerated: hard=%v suspect=%q", hard, suspect)
	}
	hard, suspect := evaluateTunnelHealth(tunnelHealthInput{
		Now: now, ReadFailures: 3, ReadErr: readErr, ConnectedFor: time.Minute,
	})
	if hard == nil || !errors.Is(hard, readErr) || suspect != "" {
		t.Fatalf("three local read errors must return hardErr wrapping readErr, got hard=%v suspect=%q", hard, suspect)
	}
}

func TestHandshakeStaleThresholdRespectsKeepalive(t *testing.T) {
	tests := []struct {
		keepalive time.Duration
		want      time.Duration
	}{
		{0, 180 * time.Second},
		{25 * time.Second, 180 * time.Second},
		{30 * time.Second, 180 * time.Second},
		{60 * time.Second, 210 * time.Second},
		{90 * time.Second, 240 * time.Second},
	}
	for _, tc := range tests {
		if got := handshakeStaleThreshold(tc.keepalive); got != tc.want {
			t.Errorf("handshakeStaleThreshold(%s) = %s, want %s", tc.keepalive, got, tc.want)
		}
	}
}

func TestEvaluateTunnelHealthAmneziaWGStandardLiveness(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	failingDNS := routing.ProxyHealth{ConsecutiveFailures: 5}

	t.Run("startup grace period suppresses suspect", func(t *testing.T) {
		hard, suspect := evaluateTunnelHealth(tunnelHealthInput{
			Now:          now,
			ConnectedFor: 20 * time.Second,
			Health:       failingDNS,
		})
		if hard != nil || suspect != "" {
			t.Fatalf("startup grace must keep tunnel online: hard=%v suspect=%q", hard, suspect)
		}
	})

	t.Run("active RX traffic keeps tunnel online even if handshake > 180s and Proxy DNS fails", func(t *testing.T) {
		hard, suspect := evaluateTunnelHealth(tunnelHealthInput{
			Now:          now,
			ConnectedFor: 10 * time.Minute,
			Stats:        tunnel.RuntimeStats{LastHandshake: now.Add(-5 * time.Minute), RX: 8192, TX: 4096},
			Health:       failingDNS,
			Keepalive:    25 * time.Second,
			LastRXAt:     now.Add(-30 * time.Second),
			TXAtLastRX:   4096,
		})
		if hard != nil || suspect != "" {
			t.Fatalf("active RX traffic must prove tunnel liveness: hard=%v suspect=%q", hard, suspect)
		}
	})

	t.Run("fresh handshake keeps tunnel online even with 3+ Proxy DNS failures", func(t *testing.T) {
		hard, suspect := evaluateTunnelHealth(tunnelHealthInput{
			Now:          now,
			ConnectedFor: 5 * time.Minute,
			Stats:        tunnel.RuntimeStats{LastHandshake: now.Add(-time.Minute)},
			Health:       failingDNS,
		})
		if hard != nil || suspect != "" {
			t.Fatalf("fresh handshake must keep tunnel online: hard=%v suspect=%q", hard, suspect)
		}
	})

	t.Run("keepalive > 30s extends stale threshold appropriately", func(t *testing.T) {
		// With keepalive=60s, threshold is 210s (3m30s). A 195s-old handshake is still fresh.
		hard, suspect := evaluateTunnelHealth(tunnelHealthInput{
			Now:          now,
			ConnectedFor: 10 * time.Minute,
			Stats:        tunnel.RuntimeStats{LastHandshake: now.Add(-195 * time.Second), TX: 2048},
			Health:       failingDNS,
			Keepalive:    60 * time.Second,
			LastRXAt:     now.Add(-195 * time.Second),
			TXAtLastRX:   1024,
		})
		if hard != nil || suspect != "" {
			t.Fatalf("handshake within extended keepalive threshold must stay online: hard=%v suspect=%q", hard, suspect)
		}

		// At 220s (> 210s), it becomes suspect (not hardErr).
		hard, suspect = evaluateTunnelHealth(tunnelHealthInput{
			Now:          now,
			ConnectedFor: 10 * time.Minute,
			Stats:        tunnel.RuntimeStats{LastHandshake: now.Add(-220 * time.Second), TX: 2048},
			Keepalive:    60 * time.Second,
			LastRXAt:     now.Add(-220 * time.Second),
			TXAtLastRX:   1024,
		})
		if hard != nil || suspect == "" {
			t.Fatalf("stale handshake beyond extended keepalive threshold + TX progress must be suspect: hard=%v suspect=%q", hard, suspect)
		}
	})

	t.Run("idle tunnel without keepalive or DNS failures stays online indefinitely", func(t *testing.T) {
		hard, suspect := evaluateTunnelHealth(tunnelHealthInput{
			Now:          now,
			ConnectedFor: 30 * time.Minute,
			Stats:        tunnel.RuntimeStats{LastHandshake: now.Add(-10 * time.Minute), RX: 1024, TX: 1024},
			LastRXAt:     now.Add(-10 * time.Minute),
			TXAtLastRX:   1024,
		})
		if hard != nil || suspect != "" {
			t.Fatalf("idle silent tunnel must never disconnect: hard=%v suspect=%q", hard, suspect)
		}
	})

	t.Run("stale handshake and stale RX with Proxy DNS failures returns suspect (not hard disconnect)", func(t *testing.T) {
		hard, suspect := evaluateTunnelHealth(tunnelHealthInput{
			Now:          now,
			ConnectedFor: 10 * time.Minute,
			Stats:        tunnel.RuntimeStats{LastHandshake: now.Add(-4 * time.Minute), RX: 1024, TX: 2048},
			Health:       routing.ProxyHealth{ConsecutiveFailures: 3},
			LastRXAt:     now.Add(-4 * time.Minute),
			TXAtLastRX:   1024,
		})
		if hard != nil {
			t.Fatalf("stale handshake + DNS failures must trigger fallback probe, not immediate hard disconnect: %v", hard)
		}
		if suspect == "" {
			t.Fatal("expected non-empty suspectReason requiring multi-endpoint fallback confirmation")
		}
	})

	t.Run("stale handshake and stale RX with keepalive and active TX returns suspect", func(t *testing.T) {
		hard, suspect := evaluateTunnelHealth(tunnelHealthInput{
			Now:          now,
			ConnectedFor: 10 * time.Minute,
			Stats:        tunnel.RuntimeStats{LastHandshake: now.Add(-4 * time.Minute), RX: 1024, TX: 4096},
			Keepalive:    25 * time.Second,
			LastRXAt:     now.Add(-4 * time.Minute),
			TXAtLastRX:   1024,
		})
		if hard != nil {
			t.Fatalf("keepalive + active TX without RX must trigger fallback probe, not hard disconnect: %v", hard)
		}
		if suspect == "" {
			t.Fatal("expected non-empty suspectReason")
		}
	})
}

func TestInitialRoutingSettingsRecoversRulesAfterSelectingNewProfile(t *testing.T) {
	old := time.Now().Add(-time.Hour)
	items := []profiles.Profile{
		{ID: "new", Routing: defaultRoutingSource, UpdatedAt: time.Now()},
		{ID: "old", Routing: defaultRoutingSource, RoutingOverrides: "proxy domain:updates.cdn-apple.com", UpdatedAt: old},
	}
	settings := initialRoutingSettings(items, "new")
	if settings.Source != defaultRoutingSource || settings.Overrides != items[1].RoutingOverrides {
		t.Fatalf("settings=%#v", settings)
	}
}

func TestInitialRoutingSettingsPrefersSelectedRules(t *testing.T) {
	items := []profiles.Profile{
		{ID: "selected", Routing: "https://example.com/routing", RoutingOverrides: "direct domain:example.com", UpdatedAt: time.Now().Add(-time.Hour)},
		{ID: "newer", Routing: defaultRoutingSource, RoutingOverrides: "block domain:example.com", UpdatedAt: time.Now()},
	}
	settings := initialRoutingSettings(items, "selected")
	if settings.Source != items[0].Routing || settings.Overrides != items[0].RoutingOverrides {
		t.Fatalf("settings=%#v", settings)
	}
}

func TestCountNonEmptyLines(t *testing.T) {
	if got := countNonEmptyLines("proxy domain:a.example\n\n direct domain:b.example \n"); got != 2 {
		t.Fatalf("count=%d, want 2", got)
	}
}

func TestSeedRoutingCacheReusesNewestProfileCache(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	source := "https://routing.example/profile"
	updatedAt := time.Now().Add(-time.Hour).Round(time.Second)
	oldCache, err := routing.NewCache("old")
	if err != nil {
		t.Fatal(err)
	}
	bundle := &routing.Bundle{Profile: &routing.Profile{Name: "last known good", GlobalProxy: true}}
	if err := oldCache.Store(source, updatedAt, bundle); err != nil {
		t.Fatal(err)
	}
	app := &ExWGApp{items: []profiles.Profile{{ID: "old"}, {ID: "new"}}}
	if !app.seedRoutingCache(sharedRoutingCacheID, source) {
		t.Fatal("valid cache was not migrated into shared global cache")
	}
	sharedCache, err := routing.NewCache(sharedRoutingCacheID)
	if err != nil {
		t.Fatal(err)
	}
	loaded, loadedAt, err := sharedCache.Load(source)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Profile.Name != bundle.Profile.Name || !loadedAt.Equal(updatedAt) {
		t.Fatalf("loaded=%q at %v", loaded.Profile.Name, loadedAt)
	}
}

func TestRoutingDetailsWorksWithoutProfiles(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	source := "https://routing.example/profile"
	updatedAt := time.Now().Round(time.Second)
	sharedCache, err := routing.NewCache(sharedRoutingCacheID)
	if err != nil {
		t.Fatal(err)
	}
	bundle := &routing.Bundle{Profile: &routing.Profile{Name: "RoscomVPN", GlobalProxy: true}}
	if err := sharedCache.Store(source, updatedAt, bundle); err != nil {
		t.Fatal(err)
	}
	app := &ExWGApp{routingSource: source}
	details, err := app.RoutingDetails()
	if err != nil {
		t.Fatalf("RoutingDetails returned error with 0 profiles: %v", err)
	}
	if details.ProfileName != "RoscomVPN" {
		t.Fatalf("ProfileName=%q, want RoscomVPN", details.ProfileName)
	}
}

func TestDetectSystemWake(t *testing.T) {
	base := time.Now()
	if detectSystemWake(base, base.Add(2*time.Second)) {
		t.Fatal("normal 1-2s tick interval must not trigger wake reset")
	}
	if !detectSystemWake(base, base.Add(15*time.Second)) {
		t.Fatal("time jump >5s must be detected as system wake")
	}
}

func TestSetFullTunnelPersistsAndUpdatesStateAndDetails(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	app, err := NewExWGApp()
	if err != nil {
		t.Fatal(err)
	}
	if app.State().FullTunnel {
		t.Fatal("new app must default to FullTunnel=false")
	}
	initialDetails, err := app.RoutingDetails()
	if err != nil {
		t.Fatal(err)
	}
	if initialDetails.FullTunnel {
		t.Fatal("initial RoutingDetails.FullTunnel must be false")
	}

	// Busy guard must reject SetFullTunnel.
	app.mu.Lock()
	app.busy = true
	app.mu.Unlock()
	if _, err := app.SetFullTunnel(true); err == nil {
		t.Fatal("expected busy error from SetFullTunnel")
	}
	app.mu.Lock()
	app.busy = false
	app.mu.Unlock()

	// Toggle Full Tunnel ON while disconnected.
	state, err := app.SetFullTunnel(true)
	if err != nil {
		t.Fatalf("SetFullTunnel(true) failed: %v", err)
	}
	if !state.FullTunnel {
		t.Fatal("UIState.FullTunnel must be true after SetFullTunnel(true)")
	}
	if state.Busy {
		t.Fatal("UIState.Busy must be false after SetFullTunnel completes")
	}

	// No-op toggle returns cleanly.
	state, err = app.SetFullTunnel(true)
	if err != nil || !state.FullTunnel {
		t.Fatalf("idempotent SetFullTunnel(true) = (%+v, %v)", state, err)
	}

	details, err := app.RoutingDetails()
	if err != nil {
		t.Fatal(err)
	}
	if !details.FullTunnel {
		t.Fatal("RoutingDetails.FullTunnel must be true")
	}

	// Verify DPAPI persistence and reload across app restart.
	saved, exists, err := app.store.LoadRoutingSettings()
	if err != nil || !exists || !saved.FullTunnel {
		t.Fatalf("persisted RoutingSettings = (%#v, exists=%t, err=%v), want FullTunnel=true", saved, exists, err)
	}
	reloaded, err := NewExWGApp()
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.State().FullTunnel {
		t.Fatal("reloaded ExWGApp must restore FullTunnel=true from RoutingSettings")
	}

	// Verify SaveRouting preserves FullTunnel=true.
	source := defaultRoutingSource
	sharedCache, err := routing.NewCache(sharedRoutingCacheID)
	if err != nil {
		t.Fatal(err)
	}
	bundle := &routing.Bundle{Profile: &routing.Profile{Name: "TestSplit", GlobalProxy: true}}
	if err := sharedCache.Store(source, time.Now().Round(time.Second), bundle); err != nil {
		t.Fatal(err)
	}
	reloadedDetails, err := reloaded.SaveRouting(source, "direct domain:ru")
	if err != nil {
		t.Fatalf("SaveRouting failed: %v", err)
	}
	if !reloadedDetails.FullTunnel {
		t.Fatal("SaveRouting must preserve FullTunnel=true in RoutingDetails")
	}
	if !reloaded.State().FullTunnel {
		t.Fatal("SaveRouting must preserve FullTunnel=true in UIState")
	}
	savedAfterSaveRouting, exists, err := reloaded.store.LoadRoutingSettings()
	if err != nil || !exists || !savedAfterSaveRouting.FullTunnel || savedAfterSaveRouting.Overrides != "direct domain:ru" {
		t.Fatalf("SaveRouting did not preserve FullTunnel+Overrides: %#v exists=%t err=%v", savedAfterSaveRouting, exists, err)
	}

	// Verify JSON Lines IPC contract for setFullTunnel.
	var output bytes.Buffer
	rpcInput := "{\"id\":42,\"method\":\"setFullTunnel\",\"params\":{\"enabled\":false}}\n"
	if err := serveRPC(strings.NewReader(rpcInput), &output, reloaded); err != nil {
		t.Fatalf("serveRPC failed: %v", err)
	}
	var resp struct {
		ID     int64   `json:"id"`
		Result UIState `json:"result"`
		Error  string  `json:"error"`
	}
	if err := json.Unmarshal(output.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal RPC response %q: %v", output.String(), err)
	}
	if resp.ID != 42 || resp.Error != "" || resp.Result.FullTunnel {
		t.Fatalf("unexpected RPC response: %+v raw=%s", resp, output.String())
	}
	if reloaded.State().FullTunnel {
		t.Fatal("ExWGApp.FullTunnel must be false after RPC setFullTunnel(false)")
	}
}

func TestSetUseDoHDefaultsFalsePersistsAndExposesConfigDNS(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	app, err := NewExWGApp()
	if err != nil {
		t.Fatal(err)
	}

	// Save a valid AWG profile with [Interface] DNS (including an IPv6 entry on an IPv4-only config).
	validConfig := `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.10.0.2/32
DNS = 10.66.64.1, 1.1.1.1, 2606:4700:4700::1111
Jc = 6
Jmin = 10
Jmax = 80
S1 = 76
S2 = 47
S3 = 33
S4 = 12
H1 = 1
H2 = 2
H3 = 3
H4 = 4

[Peer]
PublicKey = AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=
PresharedKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.com:51820
PersistentKeepalive = 25
`
	if _, err := app.SaveProfile(ProfileEditor{Name: "Main", Config: validConfig}); err != nil {
		t.Fatalf("SaveProfile failed: %v", err)
	}

	if app.State().UseDoH {
		t.Fatal("new app must default to UseDoH=false")
	}
	details, err := app.RoutingDetails()
	if err != nil {
		t.Fatal(err)
	}
	if details.UseDoH {
		t.Fatal("initial RoutingDetails.UseDoH must be false")
	}
	wantConfigDNS := []string{"10.66.64.1", "1.1.1.1"}
	if !slices.Equal(details.ConfigDNS, wantConfigDNS) {
		t.Fatalf("RoutingDetails.ConfigDNS = %v, want %v", details.ConfigDNS, wantConfigDNS)
	}

	// Busy guard must reject SetUseDoH.
	app.mu.Lock()
	app.busy = true
	app.mu.Unlock()
	if _, err := app.SetUseDoH(true); err == nil {
		t.Fatal("expected busy error from SetUseDoH")
	}
	app.mu.Lock()
	app.busy = false
	app.mu.Unlock()

	// Enable UseDoH and verify UIState, RoutingDetails, and DPAPI persistence.
	updated, err := app.SetUseDoH(true)
	if err != nil {
		t.Fatalf("SetUseDoH(true) failed: %v", err)
	}
	if !updated.UseDoH || !app.State().UseDoH {
		t.Fatalf("UseDoH must be true after SetUseDoH(true): details=%+v state=%+v", updated, app.State())
	}

	// Verify SaveRouting and SetFullTunnel both preserve UseDoH=true.
	sharedCache, err := routing.NewCache(sharedRoutingCacheID)
	if err != nil {
		t.Fatal(err)
	}
	bundle := &routing.Bundle{Profile: &routing.Profile{Name: "TestSplit", GlobalProxy: true}}
	if err := sharedCache.Store(defaultRoutingSource, time.Now().Round(time.Second), bundle); err != nil {
		t.Fatal(err)
	}
	afterSave, err := app.SaveRouting(defaultRoutingSource, "direct domain:ru")
	if err != nil {
		t.Fatalf("SaveRouting failed: %v", err)
	}
	if !afterSave.UseDoH || !app.State().UseDoH {
		t.Fatal("SaveRouting must preserve UseDoH=true")
	}
	afterFull, err := app.SetFullTunnel(true)
	if err != nil {
		t.Fatalf("SetFullTunnel(true) failed: %v", err)
	}
	if !afterFull.UseDoH || !afterFull.FullTunnel {
		t.Fatalf("SetFullTunnel must preserve UseDoH=true: %+v", afterFull)
	}

	// Reload from DPAPI store and confirm UseDoH=true + FullTunnel=true survived restart.
	reloaded, err := NewExWGApp()
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.State().UseDoH || !reloaded.State().FullTunnel {
		t.Fatalf("reloaded app lost UseDoH/FullTunnel: %+v", reloaded.State())
	}

	// Verify JSON Lines IPC contract for setUseDoH.
	var output bytes.Buffer
	rpcInput := "{\"id\":99,\"method\":\"setUseDoH\",\"params\":{\"enabled\":false}}\n"
	if err := serveRPC(strings.NewReader(rpcInput), &output, reloaded); err != nil {
		t.Fatalf("serveRPC failed: %v", err)
	}
	var resp struct {
		ID     int64          `json:"id"`
		Result RoutingDetails `json:"result"`
		Error  string         `json:"error"`
	}
	if err := json.Unmarshal(output.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal RPC response %q: %v", output.String(), err)
	}
	if resp.ID != 99 || resp.Error != "" || resp.Result.UseDoH {
		t.Fatalf("unexpected setUseDoH RPC response: %+v raw=%s", resp, output.String())
	}
	if !slices.Equal(resp.Result.ConfigDNS, wantConfigDNS) {
		t.Fatalf("RPC RoutingDetails.ConfigDNS = %v, want %v", resp.Result.ConfigDNS, wantConfigDNS)
	}
	if reloaded.State().UseDoH {
		t.Fatal("ExWGApp.UseDoH must be false after RPC setUseDoH(false)")
	}
}
