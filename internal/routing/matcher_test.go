package routing

import (
	"net/netip"
	"testing"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

func TestMatcherUsesHappPriorityAndGeoData(t *testing.T) {
	sites, err := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{
		{
			Code: "CATEGORY-RU",
			Domain: []*geodata.Domain{
				{Type: geodata.Domain_Domain, Value: "bank.ru"},
			},
		},
		{
			Code: "YOUTUBE",
			Domain: []*geodata.Domain{
				{Type: geodata.Domain_Domain, Value: "youtube.com"},
			},
		},
		{
			Code: "ADS",
			Domain: []*geodata.Domain{
				{Type: geodata.Domain_Domain, Value: "ads.example"},
			},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	ips, err := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{
		{
			Code: "PRIVATE",
			Cidr: []*geodata.CIDR{{Ip: []byte{10, 0, 0, 0}, Prefix: 8}},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}

	profile := &Profile{
		Name:        "test",
		GlobalProxy: true,
		RouteOrder:  "block-proxy-direct",
		DirectSites: []string{"geosite:category-ru"},
		DirectIP:    []string{"geoip:private"},
		ProxySites:  []string{"geosite:youtube"},
		BlockSites:  []string{"geosite:ads"},
	}
	matcher, err := CompileMatcher(profile, sites, ips)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		domain string
		want   Action
	}{
		{"online.bank.ru", ActionDirect},
		{"www.youtube.com", ActionProxy},
		{"cdn.ads.example", ActionBlock},
		{"foreign.example", ActionProxy},
	}
	for _, test := range tests {
		if got := matcher.Domain(test.domain); got != test.want {
			t.Errorf("Domain(%q) = %s, want %s", test.domain, got, test.want)
		}
	}
	if got := matcher.IP(netip.MustParseAddr("10.20.30.40")); got != ActionDirect {
		t.Fatalf("private IP = %s, want direct", got)
	}
	if got := matcher.IP(netip.MustParseAddr("1.1.1.1")); got != ActionProxy {
		t.Fatalf("public IP = %s, want proxy", got)
	}
}

func TestPlainDomainRulesWorkWithoutGeoData(t *testing.T) {
	profile := &Profile{
		Name:        "plain",
		GlobalProxy: false,
		RouteOrder:  "block-proxy-direct",
		ProxySites:  []string{"domain:example.com", "full:only.example.net"},
		BlockSites:  []string{"regexp:^ads[0-9]+\\."},
	}
	matcher, err := CompileMatcher(profile, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := matcher.Domain("cdn.example.com"); got != ActionProxy {
		t.Fatalf("domain suffix = %s, want proxy", got)
	}
	if got := matcher.Domain("sub.only.example.net"); got != ActionDirect {
		t.Fatalf("full domain unexpectedly matched: %s", got)
	}
	if got := matcher.Domain("ads42.example.org"); got != ActionBlock {
		t.Fatalf("regexp = %s, want block", got)
	}
}

func TestMissingGeoCategoryIsAnError(t *testing.T) {
	_, err := CompileMatcher(&Profile{
		Name:        "missing",
		DirectSites: []string{"geosite:not-found"},
	}, nil, nil)
	if err == nil {
		t.Fatal("expected missing category error")
	}
}

func TestNoHiddenRussianRulesAreAdded(t *testing.T) {
	matcher, err := CompileMatcher(&Profile{
		Name:        "russian-direct",
		GlobalProxy: true,
		RouteOrder:  "block-proxy-direct",
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, domain := range []string{
		"example.ru",
		"service.gov.ru",
		"пример.рф",
		"xn--e1afmkfd.xn--p1ai",
	} {
		if got := matcher.Domain(domain); got != ActionProxy {
			t.Errorf("Domain(%q) = %s, want profile default proxy", domain, got)
		}
	}
	if got := matcher.Domain("example.com"); got != ActionProxy {
		t.Fatalf("foreign domain = %s, want proxy", got)
	}
}

func TestRussianRulesWorkWhenProfileDeclaresThem(t *testing.T) {
	matcher, err := CompileMatcher(&Profile{
		Name:        "declared",
		GlobalProxy: true,
		DirectSites: []string{"domain:ru", "domain:gov.ru", "domain:xn--p1ai"},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, domain := range []string{"example.ru", "service.gov.ru", "пример.рф"} {
		if got := matcher.Domain(domain); got != ActionDirect {
			t.Fatalf("Domain(%q) = %s, want declared direct", domain, got)
		}
	}
}

func TestExplicitBlockStillWinsInsideRussianZone(t *testing.T) {
	matcher, err := CompileMatcher(&Profile{
		Name:        "priority",
		GlobalProxy: true,
		RouteOrder:  "block-proxy-direct",
		BlockSites:  []string{"domain:blocked.рф"},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := matcher.Domain("blocked.рф"); got != ActionBlock {
		t.Fatalf("blocked domain = %s, want block", got)
	}
}

func TestLocalOverridesWinOverDownloadedRules(t *testing.T) {
	matcher, err := CompileMatcherWithOverrides(&Profile{
		GlobalProxy: true,
		RouteOrder:  "block-proxy-direct",
		BlockSites:  []string{"domain:example.com"},
		DirectSites: []string{"domain:video.example"},
	}, nil, nil, "direct domain:example.com\nproxy domain:video.example")
	if err != nil {
		t.Fatal(err)
	}
	if got := matcher.Domain("www.example.com"); got != ActionDirect {
		t.Fatalf("local direct override = %s, want direct", got)
	}
	if got := matcher.Domain("cdn.video.example"); got != ActionProxy {
		t.Fatalf("local proxy override = %s, want proxy", got)
	}
}

func TestLocalOverrideParserAcceptsAddressesAndRejectsBadActions(t *testing.T) {
	overrides, err := ParseOverrides("direct 192.0.2.10\nblock full:ads.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(overrides.DirectIP) != 1 || overrides.DirectIP[0] != "192.0.2.10/32" {
		t.Fatalf("unexpected direct IP rules: %#v", overrides.DirectIP)
	}
	if _, err := ParseOverrides("sometimes example.com"); err == nil {
		t.Fatal("expected unknown action error")
	}
}

func TestFullTunnelMatcherRoutesEverythingViaProxy(t *testing.T) {
	var nilMatcher *Matcher
	if nilMatcher.IsFullTunnel() {
		t.Fatal("nil matcher must not report IsFullTunnel")
	}
	splitMatcher, err := CompileMatcher(&Profile{Name: "split", GlobalProxy: true}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if splitMatcher.IsFullTunnel() {
		t.Fatal("split matcher must not report IsFullTunnel")
	}

	matcher := NewFullTunnelMatcher()
	if !matcher.IsFullTunnel() {
		t.Fatal("NewFullTunnelMatcher must report IsFullTunnel=true")
	}

	domains := []string{"gosuslugi.ru", "пример.рф", "apple.com", "ads.example", ""}
	addrs := []netip.Addr{
		netip.MustParseAddr("192.168.1.1"),
		netip.MustParseAddr("10.0.0.1"),
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("2001:db8::1"),
		{},
	}
	for _, domain := range domains {
		if got := matcher.Domain(domain); got != ActionProxy {
			t.Errorf("Domain(%q) = %s, want proxy", domain, got)
		}
		if got, ok := matcher.MatchDomain(domain); got != ActionProxy || !ok {
			t.Errorf("MatchDomain(%q) = (%s, %t), want (proxy, true)", domain, got, ok)
		}
		for _, addr := range addrs {
			if got := matcher.Decide(domain, addr); got != ActionProxy {
				t.Errorf("Decide(%q, %v) = %s, want proxy", domain, addr, got)
			}
			if got := matcher.Route(domain, addr); got != ActionProxy {
				t.Errorf("Route(%q, %v) = %s, want proxy", domain, addr, got)
			}
			if got := matcher.Trace(domain, addr); got != "full-tunnel proxy" {
				t.Errorf("Trace(%q, %v) = %q, want %q", domain, addr, got, "full-tunnel proxy")
			}
		}
	}
	for _, addr := range addrs {
		if got := matcher.IP(addr); got != ActionProxy {
			t.Errorf("IP(%v) = %s, want proxy", addr, got)
		}
		if got, ok := matcher.MatchIP(addr); got != ActionProxy || !ok {
			t.Errorf("MatchIP(%v) = (%s, %t), want (proxy, true)", addr, got, ok)
		}
	}
}

func TestFullTunnelProfileAndOverrides(t *testing.T) {
	defaultProfile := FullTunnelProfile(nil)
	if defaultProfile.Name != "Full Tunnel (TUN)" || !bool(defaultProfile.GlobalProxy) ||
		defaultProfile.RouteOrder != "block-proxy-direct" || defaultProfile.DomainStrategy != "AsIs" {
		t.Fatalf("unexpected default FullTunnelProfile: %#v", defaultProfile)
	}
	if defaultProfile.RemoteDNSType != "doh" || defaultProfile.RemoteDNSDomain != "dns.google" || defaultProfile.RemoteDNSIP != "8.8.8.8" {
		t.Fatalf("unexpected default remote DNS: %#v", defaultProfile)
	}
	if len(defaultProfile.DirectSites) != 0 || len(defaultProfile.ProxySites) != 0 || len(defaultProfile.BlockSites) != 0 || len(defaultProfile.DNSHosts) != 0 {
		t.Fatalf("FullTunnelProfile must not contain split rules or dns hosts: %#v", defaultProfile)
	}

	base := &Profile{
		Name:            "SplitBase",
		RemoteDNSType:   "doh",
		RemoteDNSDomain: "dns.quad9.net",
		RemoteDNSIP:     "9.9.9.9",
		DomesticDNSIP:   "77.88.8.8",
		DirectSites:     []string{"domain:ru"},
		BlockSites:      []string{"domain:ads.example"},
		DNSHosts:        map[string]string{"example.ru": "198.51.100.1"},
	}
	fromBase := FullTunnelProfile(base)
	if fromBase.RemoteDNSType != "doh" || fromBase.RemoteDNSDomain != "dns.quad9.net" || fromBase.RemoteDNSIP != "9.9.9.9" {
		t.Fatalf("expected RemoteDNS copied from base, got %#v", fromBase)
	}
	if len(fromBase.DirectSites) != 0 || len(fromBase.BlockSites) != 0 || len(fromBase.DNSHosts) != 0 {
		t.Fatalf("expected split rules and DNSHosts cleared, got %#v", fromBase)
	}

	// Empty input gets resilient Cloudflare fallback.
	emptyOv, err := FullTunnelOverrides("")
	if err != nil {
		t.Fatal(err)
	}
	if got := emptyOv.DNS["dns-proxy-fallback"]; len(got) != 1 || got[0] != "https://cloudflare-dns.com/dns-query 1.1.1.1" {
		t.Fatalf("unexpected default fallback: %#v", emptyOv.DNS)
	}

	// Direct/Block/Proxy rules and dns-direct are stripped; dns-proxy is kept.
	mixedInput := "direct domain:ru\nblock domain:ads.example\nproxy domain:youtube.com\ndns-direct 77.88.8.8\ndns-direct-fallback 77.88.8.1\ndns-proxy https://dns.quad9.net/dns-query 9.9.9.9"
	filtered, err := FullTunnelOverrides(mixedInput)
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered.DirectSites) != 0 || len(filtered.DirectIP) != 0 || len(filtered.ProxySites) != 0 || len(filtered.BlockSites) != 0 {
		t.Fatalf("non-DNS rules were not discarded: %#v", filtered)
	}
	if _, hasDirect := filtered.DNS["dns-direct"]; hasDirect {
		t.Fatalf("dns-direct must be discarded: %#v", filtered.DNS)
	}
	if _, hasDirectFallback := filtered.DNS["dns-direct-fallback"]; hasDirectFallback {
		t.Fatalf("dns-direct-fallback must be discarded: %#v", filtered.DNS)
	}
	if got := filtered.DNS["dns-proxy"]; len(got) != 1 || got[0] != "https://dns.quad9.net/dns-query 9.9.9.9" {
		t.Fatalf("dns-proxy = %#v", got)
	}
	if got := filtered.DNS["dns-proxy-fallback"]; len(got) != 1 || got[0] != "https://cloudflare-dns.com/dns-query 1.1.1.1" {
		t.Fatalf("dns-proxy-fallback = %#v", got)
	}

	// If primary dns-proxy is already 1.1.1.1, do not duplicate 1.1.1.1 as fallback.
	cfPrimary, err := FullTunnelOverrides("dns-proxy https://cloudflare-dns.com/dns-query 1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfPrimary.DNS["dns-proxy-fallback"]) != 0 {
		t.Fatalf("expected no duplicate Cloudflare fallback when primary is 1.1.1.1, got %#v", cfPrimary.DNS)
	}
}
