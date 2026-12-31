package routing

import (
	"encoding/base64"
	"net/netip"
	"strings"
	"testing"
)

const profileJSON = `{
  "Name": "RoscomVPN",
  "GlobalProxy": "true",
  "UseChunkFiles": "true",
  "RemoteDNSIP": "8.8.8.8",
  "DomesticDNSIP": "77.88.8.8",
  "Geoipurl": "https://example.com/geoip.dat",
  "Geositeurl": "https://example.com/geosite.dat",
  "RouteOrder": "block-proxy-direct",
  "DirectSites": ["geosite:category-ru"],
  "DirectIp": ["geoip:private", "10.0.0.0/8"],
  "ProxySites": ["geosite:youtube"],
  "ProxyIp": [],
  "BlockSites": ["geosite:category-ads"],
  "BlockIp": [],
  "FakeDNS": "false"
}`

func TestParsesHappDeepLink(t *testing.T) {
	link := "happ://routing/onadd/" + base64.StdEncoding.EncodeToString([]byte(profileJSON))
	profile, err := ParseProfile(link)
	if err != nil {
		t.Fatal(err)
	}
	if profile.Name != "RoscomVPN" || !bool(profile.GlobalProxy) {
		t.Fatalf("unexpected profile: %#v", profile)
	}
	if len(profile.DirectSites) != 1 || profile.DirectSites[0] != "geosite:category-ru" {
		t.Fatalf("unexpected direct sites: %#v", profile.DirectSites)
	}
}

func TestAcceptsBooleanValues(t *testing.T) {
	profile, err := ParseProfile(`{"Name":"test","GlobalProxy":false,"FakeDNS":true}`)
	if err != nil {
		t.Fatal(err)
	}
	if bool(profile.GlobalProxy) || !bool(profile.FakeDNS) {
		t.Fatalf("unexpected booleans: %#v", profile)
	}
}

func TestUseChunkFilesWarningExplainsFullDatFallback(t *testing.T) {
	profile, err := ParseProfile(profileJSON)
	if err != nil {
		t.Fatal(err)
	}
	warnings := profile.Warnings()
	if len(warnings) != 1 || !strings.Contains(warnings[0], "правила применяются полностью") || !strings.Contains(warnings[0], "больше трафика") {
		t.Fatalf("unexpected warning: %#v", warnings)
	}
}

func TestRejectsInsecureGeoDataURL(t *testing.T) {
	_, err := ParseProfile(`{"Name":"test","Geoipurl":"http://example.com/geoip.dat"}`)
	if err == nil {
		t.Fatal("expected insecure URL rejection")
	}
}

func TestParsesUniversalCustomFormatsAndDefaultsDNS(t *testing.T) {
	minimal, err := ParseProfile(`{"directSites":["domain:ru"],"blockIp":["203.0.113.10"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if minimal.Name != "Custom" || !bool(minimal.GlobalProxy) {
		t.Fatalf("unexpected minimal profile: %#v", minimal)
	}
	if minimal.RemoteDNSIP != "8.8.8.8" || minimal.DomesticDNSIP != "1.1.1.1" ||
		minimal.RemoteDNSType != "udp" || minimal.DomesticDNSType != "udp" ||
		minimal.RemoteDNSDomain != "" || minimal.DomesticDNSDomain != "" {
		t.Fatalf("expected default plain UDP DNS, got remote=(%q,%q,%q) domestic=(%q,%q,%q)",
			minimal.RemoteDNSType, minimal.RemoteDNSDomain, minimal.RemoteDNSIP,
			minimal.DomesticDNSType, minimal.DomesticDNSDomain, minimal.DomesticDNSIP)
	}
	if len(minimal.AdditionalUnknownFields) != 0 {
		t.Fatalf("camelCase known fields must not be marked unknown: %v", minimal.AdditionalUnknownFields)
	}

	b64 := base64.StdEncoding.EncodeToString([]byte(profileJSON))
	fromB64, err := ParseProfile(b64)
	if err != nil || fromB64.Name != "RoscomVPN" {
		t.Fatalf("base64 JSON parse failed: profile=%#v err=%v", fromB64, err)
	}

	htmlWithHapp := `<html><body><a href="happ://routing/onadd/` + b64 + `">Import</a></body></html>`
	fromHTML, err := ParseProfile(htmlWithHapp)
	if err != nil || fromHTML.Name != "RoscomVPN" {
		t.Fatalf("embedded happ link parse failed: profile=%#v err=%v", fromHTML, err)
	}

	plainRules := "# custom rules\ndirect domain:gov.ru\nproxy domain:youtube.com\nblock 203.0.113.0/24\ndns-proxy https://dns.google/dns-query\n"
	fromPlain, err := ParseProfile(plainRules)
	if err != nil {
		t.Fatalf("plain rule profile parse failed: %v", err)
	}
	if len(fromPlain.DirectSites) != 1 || len(fromPlain.ProxySites) != 1 || len(fromPlain.BlockIP) != 1 {
		t.Fatalf("unexpected plain rules profile: %#v", fromPlain)
	}
	bootstrap, err := DNSBootstrapAddresses(fromPlain, Overrides{})
	if err != nil || len(bootstrap[ActionProxy]) == 0 || bootstrap[ActionProxy][0].String() != "8.8.8.8" {
		t.Fatalf("expected automatic bootstrap 8.8.8.8 for dns.google, got %v (err=%v)", bootstrap, err)
	}
}

func TestApplyDNSModeDefaultPlainUDPAndOptInDoH(t *testing.T) {
	t.Run("useDoH=false uses .conf DNS over plain UDP without DoH and does not mutate base", func(t *testing.T) {
		base := &Profile{
			Name:              "RoscomVPN",
			GlobalProxy:       true,
			RemoteDNSType:     "doh",
			RemoteDNSDomain:   "dns.google",
			RemoteDNSIP:       "8.8.8.8",
			DomesticDNSType:   "doh",
			DomesticDNSDomain: "common.dot.dns.yandex.net",
			DomesticDNSIP:     "77.88.8.8",
		}
		origOverrides := Overrides{DNS: map[string][]string{}}
		configDNS := []netip.Addr{
			netip.MustParseAddr("10.66.64.1"),
			netip.MustParseAddr("1.1.1.1"),
		}

		adjusted, adjustedOv := ApplyDNSMode(base, origOverrides, configDNS, false, false)

		// Base profile and input overrides must not be mutated.
		if base.RemoteDNSType != "doh" || base.RemoteDNSIP != "8.8.8.8" || len(origOverrides.DNS) != 0 {
			t.Fatalf("ApplyDNSMode mutated inputs: base=%+v origOv=%+v", base, origOverrides)
		}

		proxyEPs, err := dnsEndpoints(adjusted, adjustedOv, ActionProxy)
		if err != nil {
			t.Fatal(err)
		}
		if len(proxyEPs) != 2 ||
			proxyEPs[0].URL != "udp://10.66.64.1" || proxyEPs[0].Bootstrap != "10.66.64.1" ||
			proxyEPs[1].URL != "udp://1.1.1.1" || proxyEPs[1].Bootstrap != "1.1.1.1" {
			t.Fatalf("unexpected Proxy endpoints: %+v", proxyEPs)
		}
		for _, ep := range proxyEPs {
			if strings.HasPrefix(ep.URL, "https://") {
				t.Fatalf("useDoH=false must never emit DoH endpoint: %+v", ep)
			}
		}

		directEPs, err := dnsEndpoints(adjusted, adjustedOv, ActionDirect)
		if err != nil {
			t.Fatal(err)
		}
		if len(directEPs) != 1 || directEPs[0].URL != "udp://77.88.8.8" || directEPs[0].Bootstrap != "77.88.8.8" {
			t.Fatalf("unexpected Direct endpoints: %+v", directEPs)
		}
	})

	t.Run("useDoH=false Split collision guard avoids Direct/Proxy route conflict", func(t *testing.T) {
		minimal, err := ParseProfile(`{"directSites":["domain:ru"]}`)
		if err != nil {
			t.Fatal(err)
		}
		configDNS := []netip.Addr{netip.MustParseAddr("1.1.1.1")}
		adjusted, adjustedOv := ApplyDNSMode(minimal, Overrides{DNS: map[string][]string{}}, configDNS, false, false)

		proxyEPs, err := dnsEndpoints(adjusted, adjustedOv, ActionProxy)
		if err != nil {
			t.Fatal(err)
		}
		directEPs, err := dnsEndpoints(adjusted, adjustedOv, ActionDirect)
		if err != nil {
			t.Fatal(err)
		}
		if len(proxyEPs) != 1 || proxyEPs[0].URL != "udp://1.1.1.1" {
			t.Fatalf("Proxy endpoints = %+v, want udp://1.1.1.1", proxyEPs)
		}
		if len(directEPs) != 1 || directEPs[0].URL != "udp://77.88.8.8" {
			t.Fatalf("Direct endpoints = %+v, want collision-free udp://77.88.8.8", directEPs)
		}
	})

	t.Run("useDoH=false with IPv6 .conf DNS wraps IPv6 literal in brackets", func(t *testing.T) {
		base := FullTunnelProfile(nil)
		configDNS := []netip.Addr{
			netip.MustParseAddr("10.66.64.1"),
			netip.MustParseAddr("2606:4700:4700::1111"),
		}
		adjusted, adjustedOv := ApplyDNSMode(base, Overrides{DNS: map[string][]string{}}, configDNS, true, false)
		proxyEPs, err := dnsEndpoints(adjusted, adjustedOv, ActionProxy)
		if err != nil {
			t.Fatal(err)
		}
		if len(proxyEPs) != 2 || proxyEPs[0].URL != "udp://10.66.64.1" || proxyEPs[1].URL != "udp://[2606:4700:4700::1111]" {
			t.Fatalf("unexpected dual-stack proxy endpoints: %+v", proxyEPs)
		}
	})

	t.Run("useDoH=false respects explicit user dns-proxy override", func(t *testing.T) {
		base := FullTunnelProfile(nil)
		ov, err := FullTunnelOverrides("dns-proxy https://dns.quad9.net/dns-query 9.9.9.9")
		if err != nil {
			t.Fatal(err)
		}
		adjusted, adjustedOv := ApplyDNSMode(base, ov, []netip.Addr{netip.MustParseAddr("10.66.64.1")}, true, false)
		proxyEPs, err := dnsEndpoints(adjusted, adjustedOv, ActionProxy)
		if err != nil {
			t.Fatal(err)
		}
		if len(proxyEPs) != 1 || proxyEPs[0].URL != "https://dns.quad9.net/dns-query" || proxyEPs[0].Bootstrap != "9.9.9.9" {
			t.Fatalf("explicit dns-proxy override was not preserved: %+v", proxyEPs)
		}
	})

	t.Run("useDoH=true preserves profile DoH and adds Full Tunnel DoH fallback", func(t *testing.T) {
		base := &Profile{
			Name:              "RoscomVPN",
			RemoteDNSType:     "doh",
			RemoteDNSDomain:   "dns.google",
			RemoteDNSIP:       "8.8.8.8",
			DomesticDNSType:   "doh",
			DomesticDNSDomain: "common.dot.dns.yandex.net",
			DomesticDNSIP:     "77.88.8.8",
		}
		adjusted, adjustedOv := ApplyDNSMode(FullTunnelProfile(base), Overrides{DNS: map[string][]string{}}, []netip.Addr{netip.MustParseAddr("10.66.64.1")}, true, true)
		proxyEPs, err := dnsEndpoints(adjusted, adjustedOv, ActionProxy)
		if err != nil {
			t.Fatal(err)
		}
		if len(proxyEPs) != 2 ||
			proxyEPs[0].URL != "https://dns.google/dns-query" || proxyEPs[0].Bootstrap != "8.8.8.8" ||
			proxyEPs[1].URL != "https://cloudflare-dns.com/dns-query" || proxyEPs[1].Bootstrap != "1.1.1.1" {
			t.Fatalf("unexpected Full Tunnel DoH endpoints: %+v", proxyEPs)
		}

		// Split mode with useDoH=true preserves profile's Direct DoH as-is.
		splitAdjusted, splitOv := ApplyDNSMode(base, Overrides{DNS: map[string][]string{}}, []netip.Addr{netip.MustParseAddr("10.66.64.1")}, false, true)
		directEPs, err := dnsEndpoints(splitAdjusted, splitOv, ActionDirect)
		if err != nil {
			t.Fatal(err)
		}
		if len(directEPs) != 1 || directEPs[0].URL != "https://common.dot.dns.yandex.net/dns-query" || directEPs[0].Bootstrap != "77.88.8.8" {
			t.Fatalf("unexpected Split Direct DoH endpoints: %+v", directEPs)
		}
	})

	t.Run("useDoH=true upgrades FullTunnelProfile(nil) and plain-UDP profiles to DoH", func(t *testing.T) {
		adjusted, adjustedOv := ApplyDNSMode(FullTunnelProfile(nil), Overrides{}, nil, true, true)
		proxyEPs, err := dnsEndpoints(adjusted, adjustedOv, ActionProxy)
		if err != nil {
			t.Fatal(err)
		}
		if len(proxyEPs) != 2 ||
			proxyEPs[0].URL != "https://dns.google/dns-query" || proxyEPs[0].Bootstrap != "8.8.8.8" ||
			proxyEPs[1].URL != "https://cloudflare-dns.com/dns-query" || proxyEPs[1].Bootstrap != "1.1.1.1" {
			t.Fatalf("expected DoH primary dns.google + cloudflare fallback, got %+v", proxyEPs)
		}

		// Known plain-UDP IP 9.9.9.9 upgrades to Quad9 DoH.
		quad9Base := &Profile{Name: "Quad9UDP", RemoteDNSType: "udp", RemoteDNSIP: "9.9.9.9"}
		quad9Adjusted, quad9Ov := ApplyDNSMode(quad9Base, Overrides{}, nil, false, true)
		quad9EPs, err := dnsEndpoints(quad9Adjusted, quad9Ov, ActionProxy)
		if err != nil {
			t.Fatal(err)
		}
		if len(quad9EPs) != 1 || quad9EPs[0].URL != "https://dns.quad9.net/dns-query" || quad9EPs[0].Bootstrap != "9.9.9.9" {
			t.Fatalf("expected Quad9 DoH upgrade, got %+v", quad9EPs)
		}

		// Unknown plain-UDP IP falls back to dns.google + 8.8.8.8 when useDoH=true.
		unknownBase := &Profile{Name: "CustomUDP", RemoteDNSType: "udp", RemoteDNSIP: "10.66.64.1"}
		unknownAdjusted, unknownOv := ApplyDNSMode(unknownBase, Overrides{}, nil, false, true)
		unknownEPs, err := dnsEndpoints(unknownAdjusted, unknownOv, ActionProxy)
		if err != nil {
			t.Fatal(err)
		}
		if len(unknownEPs) != 1 || unknownEPs[0].URL != "https://dns.google/dns-query" || unknownEPs[0].Bootstrap != "8.8.8.8" {
			t.Fatalf("expected fallback dns.google DoH for unknown plain UDP IP, got %+v", unknownEPs)
		}
	})
}
