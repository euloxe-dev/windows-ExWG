package tunnel

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDefaultConnectivityEndpointsAvoidRawIPResolversAndTrace(t *testing.T) {
	if len(DefaultConnectivityEndpoints) < 3 {
		t.Fatalf("expected at least 3 default fallback endpoints, got %d", len(DefaultConnectivityEndpoints))
	}
	forbidden := []string{"1.1.1.1", "1.0.0.1", "8.8.8.8", "9.9.9.9", "cdn-cgi/trace"}
	for _, ep := range DefaultConnectivityEndpoints {
		lower := strings.ToLower(ep.URL)
		for _, bad := range forbidden {
			if strings.Contains(lower, bad) {
				t.Fatalf("default connectivity endpoint %q must not contain %q", ep.URL, bad)
			}
		}
	}
}

func TestCheckConnectivityFallsBackAfterResetOr500(t *testing.T) {
	// Endpoint 1: abrupt connection close / RST via hijacked socket.
	rstServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				if tcp, ok := conn.(*net.TCPConn); ok {
					_ = tcp.SetLinger(0)
				}
				_ = conn.Close()
				return
			}
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer rstServer.Close()

	// Endpoint 2: HTTP 500 failure.
	fail500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream failure", http.StatusInternalServerError)
	}))
	defer fail500.Close()

	// Endpoint 3: healthy 204 fallback.
	healthy204 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer healthy204.Close()

	endpoints := []ConnectivityEndpoint{
		{URL: rstServer.URL + "/generate_204", ExpectStatus: http.StatusNoContent},
		{URL: fail500.URL + "/generate_204", ExpectStatus: http.StatusNoContent},
		{URL: healthy204.URL + "/generate_204", ExpectStatus: http.StatusNoContent},
	}

	result, err := CheckConnectivity(context.Background(), netip.Addr{}, endpoints)
	if err != nil {
		t.Fatalf("expected fallback endpoint to succeed, got error: %v", err)
	}
	if result.Endpoint != healthy204.URL+"/generate_204" {
		t.Fatalf("Endpoint = %q, want %q", result.Endpoint, healthy204.URL+"/generate_204")
	}
	if result.Attempts != 3 {
		t.Fatalf("Attempts = %d, want 3", result.Attempts)
	}
	if len(result.Errors) != 2 {
		t.Fatalf("Errors = %v, want 2 recorded failures before fallback success", result.Errors)
	}
	if !strings.HasPrefix(result.Status, "204") {
		t.Fatalf("Status = %q, want 204", result.Status)
	}
}

func TestCheckConnectivityRejectsCaptivePortalRedirectAndWrongBody(t *testing.T) {
	redirectServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://portal.example/login", http.StatusFound)
	}))
	defer redirectServer.Close()

	wrongBodyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("Captive Portal Login Page"))
	}))
	defer wrongBodyServer.Close()

	endpoints := []ConnectivityEndpoint{
		{URL: redirectServer.URL + "/generate_204", ExpectStatus: http.StatusNoContent},
		{URL: wrongBodyServer.URL + "/connecttest.txt", ExpectStatus: http.StatusOK, ExpectBody: "Microsoft Connect Test"},
	}

	result, err := CheckConnectivity(context.Background(), netip.Addr{}, endpoints)
	if err == nil {
		t.Fatalf("captive portal 302 and body mismatch must not pass; got result=%+v", result)
	}
	if result.Attempts != 2 || len(result.Errors) != 2 {
		t.Fatalf("expected 2 failed attempts, got attempts=%d errors=%v", result.Attempts, result.Errors)
	}
	if !strings.Contains(err.Error(), "302") {
		t.Fatalf("expected 302 status preserved in error, got: %v", err)
	}
}

func TestCheckConnectivityAccepts200For204AndExpectedBody(t *testing.T) {
	ok200 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("Microsoft Connect Test"))
	}))
	defer ok200.Close()

	res1, err := CheckConnectivity(context.Background(), netip.Addr{}, []ConnectivityEndpoint{
		{URL: ok200.URL + "/generate_204", ExpectStatus: http.StatusNoContent},
	})
	if err != nil || res1.Attempts != 1 {
		t.Fatalf("ExpectStatus=204 must also accept 200: res=%+v err=%v", res1, err)
	}

	res2, err := CheckConnectivity(context.Background(), netip.Addr{}, []ConnectivityEndpoint{
		{URL: ok200.URL + "/connecttest.txt", ExpectStatus: http.StatusOK, ExpectBody: "Microsoft Connect Test"},
	})
	if err != nil || res2.Attempts != 1 {
		t.Fatalf("ExpectStatus=200 + ExpectBody must pass: res=%+v err=%v", res2, err)
	}
}

func TestConfirmConnectivityLossRespectsStillAliveFallbackAndAllRounds(t *testing.T) {
	t.Run("aborts early when stillAlive turns true between rounds", func(t *testing.T) {
		var hits atomic.Int32
		failServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer failServer.Close()

		var aliveChecks atomic.Int32
		stillAlive := func() bool {
			// False before round 1 and right after round 1; turns true after backoff before round 2.
			return aliveChecks.Add(1) >= 3
		}
		endpoints := []ConnectivityEndpoint{{URL: failServer.URL, ExpectStatus: http.StatusNoContent}}
		dead, err := ConfirmConnectivityLoss(context.Background(), netip.Addr{}, endpoints, []time.Duration{5 * time.Millisecond, 5 * time.Millisecond}, stillAlive)
		if dead || err != nil {
			t.Fatalf("expected early recovery (dead=false, err=nil), got dead=%t err=%v", dead, err)
		}
		if hits.Load() != 1 {
			t.Fatalf("expected only 1 probe round before stillAlive aborted, got %d", hits.Load())
		}
	})

	t.Run("aborts early when round 2 succeeds on fallback", func(t *testing.T) {
		var round atomic.Int32
		flaky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if round.Add(1) == 1 {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		defer flaky.Close()

		endpoints := []ConnectivityEndpoint{{URL: flaky.URL, ExpectStatus: http.StatusNoContent}}
		dead, err := ConfirmConnectivityLoss(context.Background(), netip.Addr{}, endpoints, []time.Duration{5 * time.Millisecond, 5 * time.Millisecond}, func() bool { return false })
		if dead || err != nil {
			t.Fatalf("expected recovery on round 2 (dead=false, err=nil), got dead=%t err=%v", dead, err)
		}
		if round.Load() != 2 {
			t.Fatalf("expected 2 rounds, got %d", round.Load())
		}
	})

	t.Run("confirms dead only after all rounds fail across all endpoints", func(t *testing.T) {
		var ep1Hits, ep2Hits atomic.Int32
		s1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ep1Hits.Add(1)
			w.WriteHeader(http.StatusBadGateway)
		}))
		defer s1.Close()
		s2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ep2Hits.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer s2.Close()

		endpoints := []ConnectivityEndpoint{
			{URL: s1.URL, ExpectStatus: http.StatusNoContent},
			{URL: s2.URL, ExpectStatus: http.StatusNoContent},
		}
		dead, err := ConfirmConnectivityLoss(context.Background(), netip.Addr{}, endpoints, []time.Duration{5 * time.Millisecond, 5 * time.Millisecond}, func() bool { return false })
		if !dead || err == nil {
			t.Fatalf("expected dead=true and error after 3 failed rounds, got dead=%t err=%v", dead, err)
		}
		if ep1Hits.Load() != 3 || ep2Hits.Load() != 3 {
			t.Fatalf("expected 3 attempts per endpoint, got ep1=%d ep2=%d", ep1Hits.Load(), ep2Hits.Load())
		}
	})

	t.Run("respects context cancellation", func(t *testing.T) {
		failServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
		}))
		defer failServer.Close()

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(15 * time.Millisecond)
			cancel()
		}()
		endpoints := []ConnectivityEndpoint{{URL: failServer.URL, ExpectStatus: http.StatusNoContent}}
		dead, err := ConfirmConnectivityLoss(ctx, netip.Addr{}, endpoints, []time.Duration{time.Second, time.Second}, func() bool { return false })
		if dead {
			t.Fatal("cancelled context must not confirm dead")
		}
		if err == nil {
			t.Fatal("expected context error on cancellation")
		}
	})
}
