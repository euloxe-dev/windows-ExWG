package routing

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type recordedRoutes struct {
	action    Action
	addresses []netip.Addr
	ttl       time.Duration
	err       error
}

func (routes *recordedRoutes) Apply(_ context.Context, action Action, addresses []netip.Addr, ttl time.Duration) error {
	routes.action = action
	routes.addresses = append([]netip.Addr(nil), addresses...)
	routes.ttl = ttl
	return routes.err
}

func TestDNSRouterSuppressesDirectIPv6WithoutPhysicalGateway(t *testing.T) {
	server := startTestDNSServer(t)
	matcher, err := CompileMatcher(&Profile{Name: "test", GlobalProxy: false}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	routes := &recordedRoutes{err: ErrDirectIPv6Unavailable}
	router := &DNSRouter{
		Profile: &Profile{Name: "test", RemoteDNSIP: server, DomesticDNSIP: server},
		Matcher: matcher,
		Routes:  routes,
	}
	request := new(dns.Msg)
	request.SetQuestion("direct.example.", dns.TypeAAAA)
	response, err := router.Resolve(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if response.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %d, want NOERROR", response.Rcode)
	}
	if len(response.Answer) != 0 {
		t.Fatalf("answers = %v, want an empty AAAA answer", response.Answer)
	}
	if routes.action != ActionDirect || len(routes.addresses) != 1 || !routes.addresses[0].Is6() {
		t.Fatalf("unexpected route attempt: %#v", routes)
	}
}

func TestDNSRouterBlocksWithoutCallingUpstream(t *testing.T) {
	matcher, err := CompileMatcher(&Profile{
		Name:       "test",
		BlockSites: []string{"domain:ads.example"},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	router := &DNSRouter{Profile: &Profile{Name: "test"}, Matcher: matcher}
	request := new(dns.Msg)
	request.SetQuestion("cdn.ads.example.", dns.TypeA)
	response, err := router.Resolve(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if response.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode = %d, want NXDOMAIN", response.Rcode)
	}
}

func TestDNSRouterCanAtomicallyReplaceRules(t *testing.T) {
	firstProfile := &Profile{Name: "first"}
	firstMatcher, err := CompileMatcher(&Profile{Name: "first", GlobalProxy: true}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	router := &DNSRouter{Profile: firstProfile, Matcher: firstMatcher}

	secondProfile := &Profile{Name: "second"}
	secondMatcher, err := CompileMatcher(&Profile{Name: "second", BlockSites: []string{"domain:example.com"}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	router.Update(secondProfile, secondMatcher)

	profile, matcher := router.snapshot()
	if profile.Name != "second" || matcher.Domain("example.com") != ActionBlock {
		t.Fatal("routing profile and matcher were not replaced together")
	}
}

func TestDNSRouterAppliesRouteBeforeReturningAnswer(t *testing.T) {
	server := startTestDNSServer(t)
	matcher, err := CompileMatcher(&Profile{
		Name:        "test",
		GlobalProxy: false,
		ProxySites:  []string{"domain:youtube.com"},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	routes := new(recordedRoutes)
	router := &DNSRouter{
		Profile: &Profile{Name: "test", RemoteDNSIP: server, DomesticDNSIP: server},
		Matcher: matcher,
		Routes:  routes,
	}
	request := new(dns.Msg)
	request.SetQuestion("www.youtube.com.", dns.TypeA)
	response, err := router.Resolve(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Answer) != 1 {
		t.Fatalf("answers = %d, want 1", len(response.Answer))
	}
	if routes.action != ActionProxy || len(routes.addresses) != 1 || routes.addresses[0].String() != "203.0.113.10" {
		t.Fatalf("unexpected route: %#v", routes)
	}
	if routes.ttl != 120*time.Second {
		t.Fatalf("ttl = %s, want 2m", routes.ttl)
	}
	if health := router.ProxyHealth(); health.ConsecutiveFailures != 0 || health.LastSuccess.IsZero() {
		t.Fatalf("unexpected proxy health after success: %+v", health)
	}
}

func TestDNSRouterTracksConsecutiveProxyFailures(t *testing.T) {
	matcher, err := CompileMatcher(&Profile{Name: "test", GlobalProxy: true}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	router := &DNSRouter{
		Profile: &Profile{Name: "test", RemoteDNSIP: "127.0.0.1:1"},
		Matcher: matcher,
	}
	request := new(dns.Msg)
	request.SetQuestion("unavailable.example.", dns.TypeA)
	for attempt := 0; attempt < 3; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, resolveErr := router.Resolve(ctx, request)
		cancel()
		if resolveErr == nil {
			t.Fatal("expected the unavailable proxy resolver to fail")
		}
	}
	health := router.ProxyHealth()
	if health.ConsecutiveFailures != 3 || health.LastFailure.IsZero() {
		t.Fatalf("unexpected proxy health after failures: %+v", health)
	}
}

func TestDNSRouterExplainsEffectiveDomainRoute(t *testing.T) {
	server := startTestDNSServer(t)
	matcher, err := CompileMatcher(&Profile{
		Name:       "test",
		ProxySites: []string{"domain:downloads.example"},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	routes := new(recordedRoutes)
	router := &DNSRouter{
		Profile: &Profile{Name: "test", RemoteDNSIP: server, DomesticDNSIP: server},
		Matcher: matcher,
		Routes:  routes,
	}
	explanation, err := router.ExplainDomain(context.Background(), "Downloads.Example.")
	if err != nil {
		t.Fatal(err)
	}
	if explanation.Domain != "downloads.example" || explanation.Action != ActionProxy {
		t.Fatalf("unexpected explanation: %+v", explanation)
	}
	if len(explanation.Addresses) != 2 || routes.action != ActionProxy {
		t.Fatalf("addresses=%v route=%+v", explanation.Addresses, routes)
	}
}

func TestDNSRouterExplainsIPBlockedDomain(t *testing.T) {
	server := startTestDNSServer(t)
	matcher, err := CompileMatcher(&Profile{
		Name:    "test",
		BlockIP: []string{"203.0.113.0/24"},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	routes := new(recordedRoutes)
	router := &DNSRouter{
		Profile: &Profile{Name: "test", RemoteDNSIP: server, DomesticDNSIP: server},
		Matcher: matcher,
		Routes:  routes,
	}
	explanation, err := router.ExplainDomain(context.Background(), "ip-blocked.example.")
	if err != nil {
		t.Fatal(err)
	}
	if explanation.Action != ActionBlock {
		t.Fatalf("expected ActionBlock for IP-blocked domain, got %+v", explanation)
	}
	if len(explanation.Addresses) == 0 || explanation.Addresses[0].String() != "203.0.113.10" {
		t.Fatalf("expected blocked IP in explanation addresses, got %+v", explanation.Addresses)
	}
}

func TestDNSRouterStaticHostStillReceivesDirectRoute(t *testing.T) {
	profile := &Profile{
		Name:        "test",
		GlobalProxy: true,
		DirectSites: []string{"domain:ru"},
		DNSHosts:    map[string]string{"lknpd.nalog.ru": "213.24.64.181"},
	}
	matcher, err := CompileMatcher(profile, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	routes := new(recordedRoutes)
	router := &DNSRouter{Profile: profile, Matcher: matcher, Routes: routes}
	request := new(dns.Msg)
	request.SetQuestion("lknpd.nalog.ru.", dns.TypeA)
	response, err := router.Resolve(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Answer) != 1 {
		t.Fatalf("answers = %v, want the static DnsHosts address", response.Answer)
	}
	if routes.action != ActionDirect || len(routes.addresses) != 1 || routes.addresses[0].String() != "213.24.64.181" {
		t.Fatalf("static host must get a Direct route, got %#v", routes)
	}
}

type noIPv6Routes struct {
	recordedRoutes
}

func (*noIPv6Routes) SupportsIPv6(Action) bool {
	return false
}

func TestDNSRouterShortCircuitsAAAAWhenIPv6Unavailable(t *testing.T) {
	matcher, err := CompileMatcher(&Profile{Name: "test", GlobalProxy: true}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	router := &DNSRouter{
		Profile: &Profile{Name: "test", RemoteDNSIP: "127.0.0.1:1", DomesticDNSIP: "127.0.0.1:1"},
		Matcher: matcher,
		Routes:  new(noIPv6Routes),
	}
	request := new(dns.Msg)
	request.SetQuestion("proxy.example.", dns.TypeAAAA)
	response, err := router.Resolve(context.Background(), request)
	if err != nil {
		t.Fatalf("expected local NODATA without upstream lookup, got error: %v", err)
	}
	if response.Rcode != dns.RcodeSuccess || len(response.Answer) != 0 {
		t.Fatalf("unexpected AAAA response: %+v", response)
	}
}

func TestDNSRouterSuppressesProxyIPv6WithoutTunnelIPv6(t *testing.T) {
	server := startTestDNSServer(t)
	matcher, err := CompileMatcher(&Profile{Name: "test", GlobalProxy: true}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	routes := &recordedRoutes{err: ErrDirectIPv6Unavailable}
	router := &DNSRouter{
		Profile: &Profile{Name: "test", RemoteDNSIP: server, DomesticDNSIP: server},
		Matcher: matcher,
		Routes:  routes,
	}
	request := new(dns.Msg)
	request.SetQuestion("proxy.example.", dns.TypeAAAA)
	response, err := router.Resolve(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if response.Rcode != dns.RcodeSuccess || len(response.Answer) != 0 {
		t.Fatalf("expected empty AAAA answer for IPv4-only tunnel, got %v", response.Answer)
	}
}

func TestDNSRouterResetTransportsClearsFailures(t *testing.T) {
	router := &DNSRouter{proxyFailures: 4}
	router.ensureState()
	router.down["proxy https://dns.google/dns-query"] = time.Now().Add(time.Minute)
	router.ResetTransports()
	if health := router.ProxyHealth(); health.ConsecutiveFailures != 0 {
		t.Fatalf("expected consecutive failures reset, got %+v", health)
	}
}

type recordedRouteCall struct {
	action    Action
	addresses []netip.Addr
}

type multiRecordedRoutes struct {
	mu    sync.Mutex
	calls []recordedRouteCall
	err   error
}

func (routes *multiRecordedRoutes) Apply(_ context.Context, action Action, addresses []netip.Addr, _ time.Duration) error {
	routes.mu.Lock()
	routes.calls = append(routes.calls, recordedRouteCall{
		action:    action,
		addresses: append([]netip.Addr(nil), addresses...),
	})
	routes.mu.Unlock()
	return routes.err
}

type directOnlyIPv6Routes struct {
	recordedRoutes
}

func (*directOnlyIPv6Routes) SupportsIPv6(action Action) bool {
	return action == ActionDirect
}

func TestFullTunnelDNSResolvesAllDomainsViaProxyWithoutCallingDirect(t *testing.T) {
	var proxyHits, directHits atomic.Int32
	proxyServer := startCustomTestDNSServer(t, func(writer dns.ResponseWriter, request *dns.Msg) {
		proxyHits.Add(1)
		response := new(dns.Msg)
		response.SetReply(request)
		if request.Question[0].Qtype == dns.TypeA {
			response.Answer = append(response.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
				A:   net.ParseIP("203.0.113.42").To4(),
			})
		}
		_ = writer.WriteMsg(response)
	})
	directServer := startCustomTestDNSServer(t, func(writer dns.ResponseWriter, request *dns.Msg) {
		directHits.Add(1)
		response := new(dns.Msg)
		response.SetRcode(request, dns.RcodeServerFailure)
		_ = writer.WriteMsg(response)
	})

	routes := new(multiRecordedRoutes)
	router := &DNSRouter{
		Profile: &Profile{
			Name:          "Full Tunnel (TUN)",
			GlobalProxy:   true,
			RemoteDNSIP:   proxyServer,
			DomesticDNSIP: directServer,
		},
		Matcher: NewFullTunnelMatcher(),
		Routes:  routes,
	}

	router.Warmup(context.Background())
	if directHits.Load() != 0 {
		t.Fatalf("Full Tunnel Warmup must not contact Direct DNS, got %d hits", directHits.Load())
	}
	if proxyHits.Load() == 0 {
		t.Fatal("Full Tunnel Warmup must contact Proxy DNS")
	}

	for _, domain := range []string{"gosuslugi.ru.", "ads.example.", "apple.com."} {
		request := new(dns.Msg)
		request.SetQuestion(domain, dns.TypeA)
		response, err := router.Resolve(context.Background(), request)
		if err != nil {
			t.Fatalf("Resolve(%s) failed: %v", domain, err)
		}
		if len(response.Answer) != 1 {
			t.Fatalf("Resolve(%s) answers = %v, want 1", domain, response.Answer)
		}
	}
	if directHits.Load() != 0 {
		t.Fatalf("Full Tunnel Resolve must never call Direct DNS, got %d hits", directHits.Load())
	}
	if len(routes.calls) != 3 {
		t.Fatalf("expected 3 route Apply calls, got %d: %+v", len(routes.calls), routes.calls)
	}
	for _, call := range routes.calls {
		if call.action != ActionProxy || len(call.addresses) != 1 || call.addresses[0].String() != "203.0.113.42" {
			t.Fatalf("unexpected route call: %+v", call)
		}
	}
}

func TestFullTunnelDNSSkipsPrivateAndLoopbackRoutes(t *testing.T) {
	proxyServer := startCustomTestDNSServer(t, func(writer dns.ResponseWriter, request *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(request)
		switch request.Question[0].Name {
		case "router.local.":
			response.Answer = append(response.Answer,
				&dns.A{Hdr: dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.168.1.1").To4()},
				&dns.A{Hdr: dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("127.0.0.1").To4()},
			)
		case "linklocal.local.":
			response.Answer = append(response.Answer,
				&dns.AAAA{Hdr: dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("fe80::1")},
				&dns.AAAA{Hdr: dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("fd12::1")},
			)
		case "mixed.example.":
			response.Answer = append(response.Answer,
				&dns.A{Hdr: dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("10.0.0.5").To4()},
				&dns.A{Hdr: dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("203.0.113.20").To4()},
			)
		}
		_ = writer.WriteMsg(response)
	})

	routes := new(multiRecordedRoutes)
	router := &DNSRouter{
		Profile: &Profile{Name: "Full Tunnel (TUN)", GlobalProxy: true, RemoteDNSIP: proxyServer},
		Matcher: NewFullTunnelMatcher(),
		Routes:  routes,
	}

	reqLocal := new(dns.Msg)
	reqLocal.SetQuestion("router.local.", dns.TypeA)
	respLocal, err := router.Resolve(context.Background(), reqLocal)
	if err != nil {
		t.Fatal(err)
	}
	if len(respLocal.Answer) != 2 {
		t.Fatalf("expected LAN/loopback DNS records returned intact, got %v", respLocal.Answer)
	}

	reqV6 := new(dns.Msg)
	reqV6.SetQuestion("linklocal.local.", dns.TypeAAAA)
	if _, err := router.Resolve(context.Background(), reqV6); err != nil {
		t.Fatal(err)
	}

	if len(routes.calls) != 0 {
		t.Fatalf("private/loopback/link-local addresses must not trigger Apply in Full Tunnel, got %+v", routes.calls)
	}

	reqMixed := new(dns.Msg)
	reqMixed.SetQuestion("mixed.example.", dns.TypeA)
	if _, err := router.Resolve(context.Background(), reqMixed); err != nil {
		t.Fatal(err)
	}
	if len(routes.calls) != 1 || routes.calls[0].action != ActionProxy || len(routes.calls[0].addresses) != 1 || routes.calls[0].addresses[0].String() != "203.0.113.20" {
		t.Fatalf("only public IP should receive proxy route, got %+v", routes.calls)
	}
}

func TestFullTunnelDNSShortCircuitsAAAAWhenTunnelIPv6Disabled(t *testing.T) {
	// Even when physical Direct supports IPv6, Full Tunnel with IPv4-only tunnel
	// must immediately return NOERROR/NODATA without hitting upstream DNS.
	router := &DNSRouter{
		Profile: &Profile{Name: "Full Tunnel (TUN)", GlobalProxy: true, RemoteDNSIP: "127.0.0.1:1"},
		Matcher: NewFullTunnelMatcher(),
		Routes:  new(directOnlyIPv6Routes),
	}
	request := new(dns.Msg)
	request.SetQuestion("ipv6.example.", dns.TypeAAAA)
	response, err := router.Resolve(context.Background(), request)
	if err != nil {
		t.Fatalf("expected immediate NODATA without upstream lookup, got error: %v", err)
	}
	if response.Rcode != dns.RcodeSuccess || len(response.Answer) != 0 {
		t.Fatalf("unexpected AAAA response: %+v", response)
	}
}

func TestDNSBootstrapAddressesForActions(t *testing.T) {
	profile := FullTunnelProfile(nil)
	overrides, err := FullTunnelOverrides("direct domain:ru\ndns-direct 77.88.8.8")
	if err != nil {
		t.Fatal(err)
	}

	proxyOnly, err := DNSBootstrapAddressesForActions(profile, overrides, ActionProxy)
	if err != nil {
		t.Fatal(err)
	}
	if len(proxyOnly[ActionDirect]) != 0 {
		t.Fatalf("expected no Direct bootstrap addresses, got %v", proxyOnly[ActionDirect])
	}
	if len(proxyOnly[ActionProxy]) != 2 || proxyOnly[ActionProxy][0].String() != "8.8.8.8" || proxyOnly[ActionProxy][1].String() != "1.1.1.1" {
		t.Fatalf("expected [8.8.8.8, 1.1.1.1] for ActionProxy, got %v", proxyOnly[ActionProxy])
	}

	cfOverrides, err := FullTunnelOverrides("dns-proxy https://cloudflare-dns.com/dns-query 1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	cfOnly, err := DNSBootstrapAddressesForActions(profile, cfOverrides, ActionProxy)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfOnly[ActionProxy]) != 1 || cfOnly[ActionProxy][0].String() != "1.1.1.1" {
		t.Fatalf("expected [1.1.1.1] when primary is Cloudflare, got %v", cfOnly[ActionProxy])
	}

	customFallback, err := FullTunnelOverrides("dns-proxy https://dns.quad9.net/dns-query 9.9.9.9\ndns-proxy-fallback https://dns.adguard-dns.com/dns-query 94.140.14.14")
	if err != nil {
		t.Fatal(err)
	}
	customRoutes, err := DNSBootstrapAddressesForActions(profile, customFallback, ActionProxy)
	if err != nil {
		t.Fatal(err)
	}
	if len(customRoutes[ActionProxy]) != 2 || customRoutes[ActionProxy][0].String() != "9.9.9.9" || customRoutes[ActionProxy][1].String() != "94.140.14.14" {
		t.Fatalf("expected [9.9.9.9, 94.140.14.14], got %v", customRoutes[ActionProxy])
	}
}

func startCustomTestDNSServer(t *testing.T, handler func(dns.ResponseWriter, *dns.Msg)) string {
	t.Helper()
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{
		PacketConn: packet,
		Handler:    dns.HandlerFunc(handler),
	}
	go func() {
		_ = server.ActivateAndServe()
	}()
	t.Cleanup(func() {
		_ = server.Shutdown()
	})
	return packet.LocalAddr().String()
}

func startTestDNSServer(t *testing.T) string {
	t.Helper()
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{
		PacketConn: packet,
		Handler: dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
			response := new(dns.Msg)
			response.SetReply(request)
			if request.Question[0].Qtype == dns.TypeAAAA {
				response.Answer = append(response.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 120},
					AAAA: net.ParseIP("2001:db8::10"),
				})
			} else {
				response.Answer = append(response.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
					A:   net.ParseIP("203.0.113.10").To4(),
				})
			}
			_ = writer.WriteMsg(response)
		}),
	}
	go func() {
		_ = server.ActivateAndServe()
	}()
	t.Cleanup(func() {
		_ = server.Shutdown()
	})
	return packet.LocalAddr().String()
}
