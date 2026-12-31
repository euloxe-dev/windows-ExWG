package routing

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

type BoolValue bool

func (value *BoolValue) UnmarshalJSON(data []byte) error {
	var boolean bool
	if err := json.Unmarshal(data, &boolean); err == nil {
		*value = BoolValue(boolean)
		return nil
	}
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return errors.New("ожидается true/false")
	}
	parsed, err := strconv.ParseBool(strings.TrimSpace(text))
	if err != nil {
		return errors.New("ожидается true/false")
	}
	*value = BoolValue(parsed)
	return nil
}

// MarshalJSON keeps provider fields that this client does not understand yet.
// They remain visible in diagnostics instead of silently disappearing after a
// cache refresh.
func (profile Profile) MarshalJSON() ([]byte, error) {
	type plain Profile
	data, err := json.Marshal(plain(profile))
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, err
	}
	for name, value := range profile.AdditionalUnknownFields {
		if _, exists := fields[name]; !exists {
			fields[name] = value
		}
	}
	return json.Marshal(fields)
}

func (profile *Profile) Warnings() []string {
	var result []string
	if profile.UseChunkFiles {
		result = append(result, "Профиль предлагает чанковое обновление GeoSite/GeoIP. Windows скачивает полные DAT: правила применяются полностью, но обновление использует больше трафика.")
	}
	for name := range profile.AdditionalUnknownFields {
		result = append(result, "Не поддерживается: "+name+" (поле сохранено)")
	}
	sort.Strings(result)
	return result
}

type Profile struct {
	Name              string            `json:"Name"`
	GlobalProxy       BoolValue         `json:"GlobalProxy"`
	UseChunkFiles     BoolValue         `json:"UseChunkFiles"`
	RemoteDNS         string            `json:"RemoteDns"`
	DomesticDNS       string            `json:"DomesticDns"`
	RemoteDNSType     string            `json:"RemoteDNSType"`
	RemoteDNSDomain   string            `json:"RemoteDNSDomain"`
	RemoteDNSIP       string            `json:"RemoteDNSIP"`
	DomesticDNSType   string            `json:"DomesticDNSType"`
	DomesticDNSDomain string            `json:"DomesticDNSDomain"`
	DomesticDNSIP     string            `json:"DomesticDNSIP"`
	GeoIPURL          string            `json:"Geoipurl"`
	GeoSiteURL        string            `json:"Geositeurl"`
	LastUpdated       string            `json:"LastUpdated"`
	DNSHosts          map[string]string `json:"DnsHosts"`
	RouteOrder        string            `json:"RouteOrder"`
	DirectSites       []string          `json:"DirectSites"`
	DirectIP          []string          `json:"DirectIp"`
	ProxySites        []string          `json:"ProxySites"`
	ProxyIP           []string          `json:"ProxyIp"`
	BlockSites        []string          `json:"BlockSites"`
	BlockIP           []string          `json:"BlockIp"`
	DomainStrategy    string            `json:"DomainStrategy"`
	FakeDNS           BoolValue         `json:"FakeDNS"`

	AdditionalUnknownFields map[string]json.RawMessage `json:"-"`
}

func ParseProfile(input string) (*Profile, error) {
	input = strings.TrimSpace(strings.TrimPrefix(input, "\ufeff"))
	if input == "" {
		return nil, errors.New("профиль маршрутизации пуст")
	}

	if strings.HasPrefix(strings.ToLower(input), "happ://") {
		decoded, err := decodeHappLink(input)
		if err != nil {
			return nil, err
		}
		input = strings.TrimSpace(decoded)
	} else if embedded, ok := extractEmbeddedHappLink(input); ok {
		decoded, err := decodeHappLink(embedded)
		if err != nil {
			return nil, err
		}
		input = strings.TrimSpace(decoded)
	} else if !strings.HasPrefix(input, "{") {
		if decoded, err := decodeBase64Payload(input); err == nil {
			trimmed := strings.TrimSpace(strings.TrimPrefix(decoded, "\ufeff"))
			if strings.HasPrefix(trimmed, "{") {
				input = trimmed
			} else if strings.HasPrefix(strings.ToLower(trimmed), "happ://") {
				if fromHapp, err := decodeHappLink(trimmed); err == nil {
					input = strings.TrimSpace(fromHapp)
				}
			}
		}
	}

	if !strings.HasPrefix(input, "{") {
		if plainProfile, ok := parsePlainRuleProfile(input); ok {
			return plainProfile, nil
		}
	}

	var allFields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(input), &allFields); err != nil {
		return nil, fmt.Errorf("не удалось прочитать JSON профиля: %w", err)
	}
	var profile Profile
	if err := json.Unmarshal([]byte(input), &profile); err != nil {
		return nil, fmt.Errorf("неверные поля профиля: %w", err)
	}

	known := map[string]struct{}{
		"name": {}, "globalproxy": {}, "usechunkfiles": {}, "remotedns": {}, "domesticdns": {},
		"remotednstype": {}, "remotednsdomain": {}, "remotednsip": {}, "domesticdnstype": {},
		"domesticdnsdomain": {}, "domesticdnsip": {}, "geoipurl": {}, "geositeurl": {},
		"lastupdated": {}, "dnshosts": {}, "routeorder": {}, "directsites": {}, "directip": {},
		"proxysites": {}, "proxyip": {}, "blocksites": {}, "blockip": {}, "domainstrategy": {},
		"fakedns": {},
	}
	hasGlobalProxy := false
	profile.AdditionalUnknownFields = make(map[string]json.RawMessage)
	for name, value := range allFields {
		lower := strings.ToLower(name)
		if lower == "globalproxy" {
			hasGlobalProxy = true
		}
		if _, ok := known[lower]; !ok {
			profile.AdditionalUnknownFields[name] = value
		}
	}
	if !hasGlobalProxy && len(profile.ProxySites) == 0 && len(profile.ProxyIP) == 0 {
		profile.GlobalProxy = true
	}

	if err := profile.Validate(); err != nil {
		return nil, err
	}
	return &profile, nil
}

func extractEmbeddedHappLink(input string) (string, bool) {
	lower := strings.ToLower(input)
	idx := strings.Index(lower, "happ://routing/")
	if idx < 0 {
		return "", false
	}
	rest := input[idx:]
	end := strings.IndexAny(rest, " \t\r\n\"'<>")
	if end >= 0 {
		rest = rest[:end]
	}
	return strings.TrimSpace(rest), true
}

func parsePlainRuleProfile(input string) (*Profile, bool) {
	overrides, err := ParseOverrides(input)
	if err != nil {
		return nil, false
	}
	ruleCount := len(overrides.DirectSites) + len(overrides.DirectIP) +
		len(overrides.ProxySites) + len(overrides.ProxyIP) +
		len(overrides.BlockSites) + len(overrides.BlockIP) +
		len(overrides.DNS)
	if ruleCount == 0 {
		return nil, false
	}
	profile := &Profile{
		Name:           "Custom",
		GlobalProxy:    true,
		RouteOrder:     "block-proxy-direct",
		DomainStrategy: "IPIfNonMatch",
		DirectSites:    overrides.DirectSites,
		DirectIP:       overrides.DirectIP,
		ProxySites:     overrides.ProxySites,
		ProxyIP:        overrides.ProxyIP,
		BlockSites:     overrides.BlockSites,
		BlockIP:        overrides.BlockIP,
		DNSHosts:       make(map[string]string),
	}
	if directDNS := overrides.DNS["dns-direct"]; len(directDNS) > 0 {
		applyPlainDNSEndpoint(&profile.DomesticDNSType, &profile.DomesticDNS, &profile.DomesticDNSIP, directDNS[len(directDNS)-1])
	}
	if proxyDNS := overrides.DNS["dns-proxy"]; len(proxyDNS) > 0 {
		applyPlainDNSEndpoint(&profile.RemoteDNSType, &profile.RemoteDNS, &profile.RemoteDNSIP, proxyDNS[len(proxyDNS)-1])
	}
	if err := profile.Validate(); err != nil {
		return nil, false
	}
	return profile, true
}

func applyPlainDNSEndpoint(dnsType, dnsServer, dnsIP *string, raw string) {
	parts := strings.Fields(strings.TrimSpace(raw))
	if len(parts) == 0 {
		return
	}
	*dnsServer = parts[0]
	if len(parts) >= 2 {
		*dnsIP = parts[1]
	}
	if parsed, err := url.Parse(parts[0]); err == nil {
		switch strings.ToLower(parsed.Scheme) {
		case "https":
			*dnsType = "doh"
		case "tls":
			*dnsType = "dot"
		case "tcp":
			*dnsType = "tcp"
		case "udp":
			*dnsType = "udp"
		}
	}
}

func decodeHappLink(link string) (string, error) {
	parsed, err := url.Parse(link)
	if err != nil {
		return "", fmt.Errorf("неверная Happ-ссылка: %w", err)
	}
	if !strings.EqualFold(parsed.Scheme, "happ") || !strings.EqualFold(parsed.Host, "routing") {
		return "", errors.New("поддерживаются только happ://routing/add и happ://routing/onadd")
	}
	parts := strings.SplitN(strings.TrimPrefix(parsed.EscapedPath(), "/"), "/", 2)
	if len(parts) != 2 || (parts[0] != "add" && parts[0] != "onadd") {
		if len(parts) == 1 && parts[0] == "off" {
			return "", errors.New("ссылка отключает маршрутизацию и не содержит профиль")
		}
		return "", errors.New("неверный формат Happ-маршрутизации")
	}
	payload, err := url.PathUnescape(parts[1])
	if err != nil {
		return "", fmt.Errorf("неверная кодировка ссылки: %w", err)
	}
	decoded, err := decodeBase64Payload(payload)
	if err != nil {
		return "", fmt.Errorf("профиль в ссылке не является Base64: %w", err)
	}
	return decoded, nil
}

func decodeBase64Payload(payload string) (string, error) {
	compact := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, strings.TrimSpace(payload))
	if compact == "" {
		return "", errors.New("пустой Base64")
	}
	for _, encoding := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if decoded, err := encoding.DecodeString(compact); err == nil {
			return string(decoded), nil
		}
	}
	return "", errors.New("некорректный Base64")
}

func (profile *Profile) Validate() error {
	profile.Name = strings.TrimSpace(profile.Name)
	if profile.Name == "" {
		profile.Name = "Custom"
	}
	if profile.RouteOrder == "" {
		profile.RouteOrder = "block-proxy-direct"
	}
	if profile.DomainStrategy == "" {
		profile.DomainStrategy = "IPIfNonMatch"
	}
	if strings.TrimSpace(profile.RemoteDNS) == "" &&
		strings.TrimSpace(profile.RemoteDNSDomain) == "" &&
		strings.TrimSpace(profile.RemoteDNSIP) == "" {
		profile.RemoteDNSType = "udp"
		profile.RemoteDNSDomain = ""
		profile.RemoteDNSIP = "8.8.8.8"
	}
	if strings.TrimSpace(profile.DomesticDNS) == "" &&
		strings.TrimSpace(profile.DomesticDNSDomain) == "" &&
		strings.TrimSpace(profile.DomesticDNSIP) == "" {
		profile.DomesticDNSType = "udp"
		profile.DomesticDNSDomain = ""
		profile.DomesticDNSIP = "1.1.1.1"
	}
	switch profile.DomainStrategy {
	case "AsIs", "IPIfNonMatch", "IPOnDemand":
	default:
		return fmt.Errorf("неподдерживаемая DomainStrategy %q", profile.DomainStrategy)
	}
	for _, kind := range []string{profile.DomesticDNSType, profile.RemoteDNSType} {
		switch strings.ToLower(strings.TrimSpace(kind)) {
		case "", "doh", "dot", "dou", "udp", "tcp":
		default:
			return fmt.Errorf("неподдерживаемый DNS type %q", kind)
		}
	}
	for _, rules := range []*[]string{&profile.DirectIP, &profile.ProxyIP, &profile.BlockIP} {
		for index, value := range *rules {
			if address, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil {
				(*rules)[index] = netip.PrefixFrom(address, address.BitLen()).String()
			}
		}
	}
	ipRules := make([]string, 0, len(profile.DirectIP)+len(profile.ProxyIP)+len(profile.BlockIP))
	ipRules = append(ipRules, profile.DirectIP...)
	ipRules = append(ipRules, profile.ProxyIP...)
	ipRules = append(ipRules, profile.BlockIP...)
	for _, value := range ipRules {
		if strings.HasPrefix(strings.ToLower(value), "geoip:") {
			continue
		}
		if _, err := netip.ParsePrefix(strings.TrimSpace(value)); err != nil {
			return fmt.Errorf("неверное IP-правило %q", value)
		}
	}
	for _, source := range []struct {
		name  string
		value string
	}{{"Geoipurl", profile.GeoIPURL}, {"Geositeurl", profile.GeoSiteURL}} {
		if source.value == "" {
			continue
		}
		parsed, err := url.Parse(source.value)
		if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" {
			return fmt.Errorf("%s должен быть HTTPS-ссылкой", source.name)
		}
	}
	normalizedHosts := make(map[string]string, len(profile.DNSHosts))
	for domain, address := range profile.DNSHosts {
		if strings.TrimSpace(domain) == "" {
			return errors.New("DnsHosts содержит пустой домен")
		}
		if _, err := netip.ParseAddr(address); err != nil {
			return fmt.Errorf("DnsHosts[%s] содержит неверный IP", domain)
		}
		normalizedHosts[normalizeDomain(domain)] = address
	}
	profile.DNSHosts = normalizedHosts
	return nil
}

// FullTunnelProfile builds a validated proxy-only profile that preserves the
// remote DNS settings from base (when present) and clears every Split rule and
// static DnsHosts entry.
func FullTunnelProfile(base *Profile) *Profile {
	profile := &Profile{
		Name:           "Full Tunnel (TUN)",
		GlobalProxy:    BoolValue(true),
		RouteOrder:     "block-proxy-direct",
		DomainStrategy: "AsIs",
		DNSHosts:       make(map[string]string),
	}
	if base != nil && (strings.TrimSpace(base.RemoteDNS) != "" ||
		strings.TrimSpace(base.RemoteDNSType) != "" ||
		strings.TrimSpace(base.RemoteDNSDomain) != "" ||
		strings.TrimSpace(base.RemoteDNSIP) != "") {
		profile.RemoteDNS = strings.TrimSpace(base.RemoteDNS)
		profile.RemoteDNSType = strings.TrimSpace(base.RemoteDNSType)
		profile.RemoteDNSDomain = strings.TrimSpace(base.RemoteDNSDomain)
		profile.RemoteDNSIP = strings.TrimSpace(base.RemoteDNSIP)
	} else {
		profile.RemoteDNSType = "udp"
		profile.RemoteDNSDomain = ""
		profile.RemoteDNSIP = "8.8.8.8"
	}
	if err := profile.Validate(); err != nil {
		profile.RemoteDNS = ""
		profile.RemoteDNSType = "udp"
		profile.RemoteDNSDomain = ""
		profile.RemoteDNSIP = "8.8.8.8"
		_ = profile.Validate()
	}
	return profile
}

// ApplyDNSMode returns cloned copies of base and overrides with Proxy/Direct
// DNS endpoints adjusted for the active DNS transport mode. By default
// (useDoH == false), Proxy DNS prefers plain UDP/TCP 53 against [Interface] DNS
// servers from the WireGuard/AmneziaWG config (falling back to plain UDP 53 to
// the profile's IP), while Direct DNS uses plain UDP/TCP 53 with a collision
// guard against Proxy bootstrap IPs. When useDoH == true, the routing profile's
// DoH settings are preserved (with a secondary DoH fallback in Full Tunnel).
func ApplyDNSMode(base *Profile, overrides Overrides, configDNS []netip.Addr, fullTunnel, useDoH bool) (*Profile, Overrides) {
	var p *Profile
	if base != nil {
		cloned := *base
		p = &cloned
	} else {
		p = &Profile{
			Name:           "Custom",
			GlobalProxy:    BoolValue(true),
			RouteOrder:     "block-proxy-direct",
			DomainStrategy: "IPIfNonMatch",
			DNSHosts:       make(map[string]string),
		}
	}

	outOverrides := overrides
	outOverrides.DNS = make(map[string][]string, len(overrides.DNS))
	for key, values := range overrides.DNS {
		if len(values) > 0 {
			outOverrides.DNS[key] = append([]string(nil), values...)
		}
	}

	if useDoH {
		if len(outOverrides.DNS["dns-proxy"]) == 0 {
			kind := strings.ToLower(strings.TrimSpace(p.RemoteDNSType))
			remoteLower := strings.ToLower(strings.TrimSpace(p.RemoteDNS))
			if kind != "doh" && kind != "dot" &&
				!strings.HasPrefix(remoteLower, "https://") &&
				!strings.HasPrefix(remoteLower, "tls://") {
				ip := extractPlainDNSIP(p.RemoteDNSIP, p.RemoteDNSDomain, p.RemoteDNS, "8.8.8.8")
				domain, resolvedIP := dohHostForIP(ip)
				p.RemoteDNSType = "doh"
				p.RemoteDNS = ""
				p.RemoteDNSDomain = domain
				p.RemoteDNSIP = resolvedIP
			}
		}
		if fullTunnel && len(outOverrides.DNS["dns-proxy-fallback"]) == 0 {
			primaryIsCloudflare := false
			if primaries := outOverrides.DNS["dns-proxy"]; len(primaries) > 0 {
				primaryIsCloudflare = endpointTargetsIP(primaries[len(primaries)-1], "1.1.1.1")
			} else {
				primaryIsCloudflare = strings.TrimSpace(p.RemoteDNSIP) == "1.1.1.1" ||
					endpointTargetsIP(p.RemoteDNSDomain, "1.1.1.1") ||
					endpointTargetsIP(p.RemoteDNS, "1.1.1.1")
			}
			if primaryIsCloudflare {
				outOverrides.DNS["dns-proxy-fallback"] = []string{"https://dns.google/dns-query 8.8.8.8"}
			} else {
				outOverrides.DNS["dns-proxy-fallback"] = []string{"https://cloudflare-dns.com/dns-query 1.1.1.1"}
			}
		}
		return p, outOverrides
	}

	// Default mode (useDoH == false): plain UDP/TCP 53 inside the tunnel.
	normalizedConfigDNS := make([]netip.Addr, 0, len(configDNS))
	seenConfigDNS := make(map[netip.Addr]bool, len(configDNS))
	for _, addr := range configDNS {
		addr = addr.Unmap()
		if !addr.IsValid() || seenConfigDNS[addr] {
			continue
		}
		seenConfigDNS[addr] = true
		normalizedConfigDNS = append(normalizedConfigDNS, addr)
	}

	if len(outOverrides.DNS["dns-proxy"]) == 0 {
		if len(normalizedConfigDNS) > 0 {
			p.RemoteDNSType = "udp"
			p.RemoteDNS = ""
			p.RemoteDNSDomain = ""
			p.RemoteDNSIP = normalizedConfigDNS[0].String()
			if len(outOverrides.DNS["dns-proxy-fallback"]) == 0 && len(normalizedConfigDNS) > 1 {
				limit := len(normalizedConfigDNS)
				if limit > 4 {
					limit = 4
				}
				fallbacks := make([]string, 0, limit-1)
				for _, addr := range normalizedConfigDNS[1:limit] {
					fallbacks = append(fallbacks, formatUDPEndpoint(addr))
				}
				outOverrides.DNS["dns-proxy-fallback"] = fallbacks
			}
		} else {
			ip := extractPlainDNSIP(p.RemoteDNSIP, p.RemoteDNSDomain, p.RemoteDNS, "8.8.8.8")
			p.RemoteDNSType = "udp"
			p.RemoteDNS = ""
			p.RemoteDNSDomain = ""
			p.RemoteDNSIP = ip
			if len(outOverrides.DNS["dns-proxy-fallback"]) == 0 {
				if ip == "1.1.1.1" {
					outOverrides.DNS["dns-proxy-fallback"] = []string{"udp://8.8.8.8"}
				} else {
					outOverrides.DNS["dns-proxy-fallback"] = []string{"udp://1.1.1.1"}
				}
			}
		}
	}

	if !fullTunnel && len(outOverrides.DNS["dns-direct"]) == 0 {
		directIP := extractPlainDNSIP(p.DomesticDNSIP, p.DomesticDNSDomain, p.DomesticDNS, "77.88.8.8")
		proxyIPs := make(map[string]bool)
		for _, addr := range normalizedConfigDNS {
			proxyIPs[addr.String()] = true
		}
		if ip := parseIPOrBootstrap(p.RemoteDNSIP); ip != "" {
			proxyIPs[ip] = true
		}
		for _, raw := range outOverrides.DNS["dns-proxy"] {
			if ip := parseIPOrBootstrap(raw); ip != "" {
				proxyIPs[ip] = true
			}
		}
		for _, raw := range outOverrides.DNS["dns-proxy-fallback"] {
			if ip := parseIPOrBootstrap(raw); ip != "" {
				proxyIPs[ip] = true
			}
		}
		if proxyIPs[directIP] {
			for _, candidate := range []string{"77.88.8.8", "8.8.4.4", "9.9.9.9", "1.0.0.1"} {
				if !proxyIPs[candidate] {
					directIP = candidate
					break
				}
			}
		}
		p.DomesticDNSType = "udp"
		p.DomesticDNS = ""
		p.DomesticDNSDomain = ""
		p.DomesticDNSIP = directIP
	}

	return p, outOverrides
}

func dohHostForIP(ip string) (domain, bootstrapIP string) {
	switch strings.TrimSpace(ip) {
	case "8.8.8.8":
		return "dns.google", "8.8.8.8"
	case "1.1.1.1":
		return "cloudflare-dns.com", "1.1.1.1"
	case "9.9.9.9":
		return "dns.quad9.net", "9.9.9.9"
	case "94.140.14.14":
		return "dns.adguard-dns.com", "94.140.14.14"
	default:
		return "dns.google", "8.8.8.8"
	}
}

func formatUDPEndpoint(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is6() {
		return "udp://[" + ip.String() + "]"
	}
	return "udp://" + ip.String()
}

func extractPlainDNSIP(ipField, domainField, legacyField, fallback string) string {
	for _, candidate := range []string{ipField, domainField, legacyField} {
		if ip := parseIPOrBootstrap(candidate); ip != "" {
			return ip
		}
	}
	return fallback
}

func parseIPOrBootstrap(raw string) string {
	parts := strings.Fields(strings.TrimSpace(raw))
	if len(parts) == 0 {
		return ""
	}
	if len(parts) >= 2 {
		if addr, err := netip.ParseAddr(strings.TrimSpace(parts[1])); err == nil {
			return addr.Unmap().String()
		}
	}
	token := strings.TrimSpace(parts[0])
	if addr, err := netip.ParseAddr(token); err == nil {
		return addr.Unmap().String()
	}
	if ap, err := netip.ParseAddrPort(token); err == nil {
		return ap.Addr().Unmap().String()
	}
	if known := defaultBootstrapIP(token); known != "" {
		return known
	}
	rawURL := token
	if !strings.Contains(rawURL, "://") {
		rawURL = "udp://" + rawURL
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	host := parsed.Hostname()
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	return defaultBootstrapIP(host)
}
