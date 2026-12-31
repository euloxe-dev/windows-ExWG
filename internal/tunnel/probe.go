package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"nexusclient/internal/debuglog"
)

// ConnectivityEndpoint describes a neutral HTTP(S) liveness endpoint used as a
// fallback when WireGuard/AmneziaWG handshake and RX counters do not confirm
// tunnel health on their own.
type ConnectivityEndpoint struct {
	URL          string
	ExpectStatus int
	ExpectBody   string
}

// DefaultConnectivityEndpoints uses neutral multi-vendor captive-portal/204
// endpoints and avoids raw-IP DNS resolvers and CDN trace paths.
var DefaultConnectivityEndpoints = []ConnectivityEndpoint{
	{URL: "https://cp.cloudflare.com/generate_204", ExpectStatus: http.StatusNoContent},
	{URL: "https://connectivitycheck.gstatic.com/generate_204", ExpectStatus: http.StatusNoContent},
	{URL: "http://www.msftconnecttest.com/connecttest.txt", ExpectStatus: http.StatusOK, ExpectBody: "Microsoft Connect Test"},
}

// ProbeResult captures the outcome of a sequential connectivity check across
// fallback endpoints.
type ProbeResult struct {
	Endpoint string
	Status   string
	Protocol string
	Latency  time.Duration
	Attempts int
	Errors   []string
}

// CheckConnectivity probes endpoints sequentially with bounded timeouts and no
// proxy, returning immediately on the first endpoint that satisfies its
// expected status and body. It returns an error only if every endpoint fails.
func CheckConnectivity(ctx context.Context, source netip.Addr, endpoints []ConnectivityEndpoint) (ProbeResult, error) {
	if len(endpoints) == 0 {
		endpoints = DefaultConnectivityEndpoints
	}
	var result ProbeResult
	var errs []error
	for _, ep := range endpoints {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			result.Errors = append(result.Errors, err.Error())
			break
		}
		result.Attempts++
		status, proto, latency, err := probeSingleEndpoint(ctx, source, ep)
		if err == nil {
			result.Endpoint = ep.URL
			result.Status = status
			result.Protocol = proto
			result.Latency = latency
			debuglog.Event("probe.HTTPS.response", "url=%s status=%s protocol=%s latency=%s attempts=%d", ep.URL, status, proto, latency, result.Attempts)
			return result, nil
		}
		debuglog.Error("probe.HTTPS", err)
		errs = append(errs, err)
		result.Errors = append(result.Errors, err.Error())
	}
	if len(errs) == 0 {
		return result, errors.New("no connectivity endpoints configured")
	}
	return result, errors.Join(errs...)
}

func probeSingleEndpoint(ctx context.Context, source netip.Addr, ep ConnectivityEndpoint) (status, protocol string, latency time.Duration, err error) {
	attemptCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if source.IsValid() {
		dialer.LocalAddr = &net.TCPAddr{IP: net.IP(source.Unmap().AsSlice())}
	}
	transport := &http.Transport{
		Proxy:               nil,
		DialContext:         dialer.DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
		ForceAttemptHTTP2:   true,
		DisableKeepAlives:   true,
	}
	client := &http.Client{
		Timeout:   6 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer client.CloseIdleConnections()

	request, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, ep.URL, nil)
	if err != nil {
		return "", "", 0, fmt.Errorf("probe %s: %w", ep.URL, err)
	}
	debuglog.Event("probe.HTTPS", "url=%s source=%s proxy=disabled", ep.URL, source)

	started := time.Now()
	response, err := client.Do(request)
	if err != nil {
		return "", "", 0, fmt.Errorf("probe %s: %w", ep.URL, err)
	}
	defer response.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 4096))
	latency = time.Since(started)
	if readErr != nil {
		return response.Status, response.Proto, latency, fmt.Errorf("probe %s response body: %w", ep.URL, readErr)
	}

	statusOK := false
	if ep.ExpectStatus == http.StatusNoContent {
		statusOK = response.StatusCode == http.StatusNoContent || response.StatusCode == http.StatusOK
	} else {
		statusOK = response.StatusCode == ep.ExpectStatus
	}
	if statusOK && ep.ExpectBody != "" {
		statusOK = strings.Contains(string(body), ep.ExpectBody)
	}
	if !statusOK {
		return response.Status, response.Proto, latency, fmt.Errorf("probe %s: unexpected status=%s protocol=%s body(first4096)=%q", ep.URL, response.Status, response.Proto, string(body))
	}
	return response.Status, response.Proto, latency, nil
}

// ConfirmConnectivityLoss executes len(backoff)+1 consecutive fallback probe
// rounds separated by backoff delays. It aborts early with confirmedDead=false
// whenever ctx is cancelled, stillAlive() reports tunnel liveness, or any
// endpoint succeeds. It returns confirmedDead=true only if every round fails
// across all endpoints while stillAlive() stays false.
func ConfirmConnectivityLoss(ctx context.Context, source netip.Addr, endpoints []ConnectivityEndpoint, backoff []time.Duration, stillAlive func() bool) (confirmedDead bool, lastErr error) {
	if backoff == nil {
		backoff = []time.Duration{5 * time.Second, 10 * time.Second}
	}
	rounds := len(backoff) + 1
	for round := 0; round < rounds; round++ {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if stillAlive != nil && stillAlive() {
			return false, nil
		}
		if _, err := CheckConnectivity(ctx, source, endpoints); err == nil {
			return false, nil
		} else {
			lastErr = err
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if stillAlive != nil && stillAlive() {
			return false, nil
		}
		if round < len(backoff) {
			delay := backoff[round]
			if delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					timer.Stop()
					return false, ctx.Err()
				case <-timer.C:
				}
			}
			if err := ctx.Err(); err != nil {
				return false, err
			}
			if stillAlive != nil && stillAlive() {
				return false, nil
			}
		}
	}
	return true, lastErr
}
