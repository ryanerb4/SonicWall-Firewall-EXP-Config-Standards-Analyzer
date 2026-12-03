package main

// Findings engine and compliance evaluation.

import (
	"sort"
	"strings"
)

type Finding struct{ Sev, Title, Detail string }

type CheckItem struct{ Item, Status, Evidence string }

type Coverage struct {
	Role    string
	Matches []*Iface
}

type RuleResult struct{ Rule, Status, Detail string }

// PortForward is one inbound NAT policy that publishes an internal host.
type PortForward struct {
	Name, Comment, Service, Ports, Iface string
	Public, PublicIPs, Target, TargetIPs string
	TransSvc                             string
	Rules                                []*Rule
	Restriction, Level                   string
}

func filterRules(rules []*Rule, keep func(*Rule) bool) []*Rule {
	var out []*Rule
	for _, r := range rules {
		if keep(r) {
			out = append(out, r)
		}
	}
	return out
}

func anyRule(rules []*Rule, pred func(*Rule) bool) bool {
	for _, r := range rules {
		if pred(r) {
			return true
		}
	}
	return false
}

// uniqueSorted is sorted({f(r) for r in rules}).
func uniqueSorted(rules []*Rule, f func(*Rule) string) []string {
	s := newSet()
	for _, r := range rules {
		s.add(f(r))
	}
	return s.sorted()
}

func ifaceIn(v *Iface, list []*Iface) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func vlansOf(cfg *Config) []*Iface {
	var out []*Iface
	for _, x := range cfg.Interfaces {
		if !inList(x.Vlan, "0", "") {
			out = append(out, x)
		}
	}
	return out
}

// vlanDesc: 'VLAN 50 · Voip · zone VOIP · 10.1.50.1/24' for one sub-interface.
func vlanDesc(v *Iface) string {
	bits := []string{"VLAN " + v.Vlan, or(v.Comment, v.Name)}
	if v.Zone != "" {
		bits = append(bits, "zone "+v.Zone)
	}
	bits = append(bits, subnet(v))
	return strings.Join(bits, " · ")
}

func vlanSortKey(v *Iface) int64 {
	if isDigits(v.Vlan) {
		return atoiLoose(v.Vlan)
	}
	return 0
}

// subnet: '10.1.50.1/24' from an interface's static IP + mask; a dash when
// the sub-interface is unnumbered (0.0.0.0, e.g. bridged / no IP).
func subnet(v *Iface) string {
	if v.IP == "" || v.IP == "0.0.0.0" {
		return "— (no IP)"
	}
	if n, ok := parseIPv4Net(v.IP + "/" + v.Mask); ok {
		return v.IP + "/" + itoa(n.prefix)
	}
	if v.Mask != "" {
		return v.IP + " / " + v.Mask
	}
	return v.IP
}

func mgmtAllow(cfg *Config) []*Rule {
	return filterRules(cfg.MgmtRules, (*Rule).allowOn)
}

func firstBlocked(cfg *Config) []string {
	if len(cfg.CFSProfiles) > 0 {
		return cfg.CFSProfiles[0].Blocked
	}
	return nil
}

func zoneMap(cfg *Config) map[string]*Zone {
	m := map[string]*Zone{}
	for _, z := range cfg.Zones {
		m[z.Name] = z
	}
	return m
}

// analyze returns (checklist, findings, VLAN role coverage, VLAN list).
// Severity: CRITICAL/HIGH/MEDIUM/LOW.
func (e *Engine) analyze(cfg *Config) ([]CheckItem, []*Finding, []Coverage, []*Iface) {
	tz := e.TrustedZone
	var findings []*Finding
	add := func(sev, title, detail string) {
		findings = append(findings, &Finding{sev, title, detail})
	}

	var lan *Zone
	for _, z := range cfg.Zones {
		if z.Name == tz {
			lan = z
			break
		}
	}
	lanCFS := lan != nil && !inList(lan.CFS, "0", "")
	lanIDP := lan != nil && !inList(lan.IDP, "0", "")

	// 1. IPS/IDS — REQUIRED on the trusted LAN
	ipsOn := lower(cfg.IPSGlobal) == "on"
	if !ipsOn {
		add("HIGH", "IPS/IDS globally disabled",
			"isIDPEnabled = '"+or(cfg.IPSGlobal, "(unset)")+"'. Intrusion "+
				"Prevention is OFF for the whole firewall.")
	}
	if !lanIDP {
		add("HIGH", "IPS/IDS not enabled on "+tz+" (required)",
			"The "+tz+" zone has no IPS/IDP profile applied "+
				"(zoneObjMyIDPProfile = 0).")
	}

	// 2. Content filtering — REQUIRED on the trusted LAN
	cfsOn := lower(cfg.CFSGlobal) == "on"
	if !cfsOn {
		add("HIGH", "Content Filtering Service globally disabled",
			"cfsEnabled = '"+or(cfg.CFSGlobal, "(unset)")+"'.")
	}
	if !lanCFS {
		add("HIGH", "Content filtering not enabled on "+tz+" "+
			"(required)",
			"The "+tz+" zone has no CFS profile applied "+
				"(zoneObjCflProfile = 0).")
	}
	var zonesMissingCFS []string
	for _, z := range cfg.Zones {
		if !e.NonCFS.has(z.Name) && z.Name != tz && inList(z.CFS, "0", "") {
			zonesMissingCFS = append(zonesMissingCFS, z.Name)
		}
	}
	if len(zonesMissingCFS) > 0 {
		add("MEDIUM", "Content filtering not enforced on other internal zones",
			"Zones without a CFS profile: "+strings.Join(zonesMissingCFS, ", "))
	}

	// License coverage for the core services
	for _, code := range []string{"IDP", "CFSP"} {
		if s := cfg.Lic.Services[code]; s != nil && s.Status != "licensed" {
			add("HIGH", s.Name+" license "+s.Status,
				"Service '"+code+"' status = "+s.Status+" "+
					"(expiry "+or(s.Exp, "n/a")+"). The control cannot enforce "+
					"without a valid license.")
		}
	}
	for _, code := range cfg.Lic.Codes {
		s := cfg.Lic.Services[code]
		if s.Status == "expired" && !inList(code, "IDP", "CFSP") {
			add("LOW", "Security service expired: "+s.Name,
				code+" expired "+s.Exp+".")
		}
	}

	// per-zone IPS profile (only meaningful when global IPS on)
	var zonesMissingIDP []string
	for _, z := range cfg.Zones {
		if !inList(z.Name, "VPN", "SSLVPN", "MULTICAST") && inList(z.IDP, "0", "") {
			zonesMissingIDP = append(zonesMissingIDP, z.Name)
		}
	}
	if ipsOn && len(zonesMissingIDP) > 0 {
		add("MEDIUM", "IPS profile not applied to all zones",
			"Zones without an IPS/IDP profile: "+strings.Join(zonesMissingIDP, ", "))
	}

	// intra-zone communication (loose east-west / inter-VLAN comm)
	var intraZones []string
	for _, z := range cfg.Zones {
		if z.Intra == "1" && z.Name != "WAN" {
			intraZones = append(intraZones, z.Name)
		}
	}
	if len(intraZones) > 0 {
		add("LOW", "Intra-zone communication allowed",
			"Devices within these zones can talk to each other unrestricted "+
				"(no inter-VLAN isolation inside the zone): "+
				strings.Join(intraZones, ", "))
	}

	// 3/4/5. Management access rules
	mgmt := mgmtAllow(cfg)
	isWAN := func(r *Rule) bool { return r.SrcZone == "WAN" }
	isLAN := func(r *Rule) bool { return !inList(r.SrcZone, "WAN", "VPN") }
	openRules := func(zone func(*Rule) bool) []*Rule {
		return filterRules(mgmt, func(r *Rule) bool { return zone(r) && r.SrcCount.isAny() })
	}
	wideRules := func(zone func(*Rule) bool) []*Rule {
		return filterRules(mgmt, func(r *Rule) bool { return zone(r) && r.SrcCount.intOver(2) })
	}

	// External (WAN) management open to Any
	for _, r := range openRules(isWAN) {
		add("CRITICAL", "External management open to the Internet",
			"WAN rule allows "+r.Service+" from "+r.SrcDesc+" "+
				"(-> "+r.DstZone+"). Restrict to 1-2 admin IPs.")
	}
	// Cleartext HTTP management on WAN (even if restricted)
	for _, r := range mgmt {
		if isWAN(r) && strings.HasPrefix(r.Service, "HTTP Management") {
			add("HIGH", "Cleartext (HTTP) management enabled on WAN",
				"WAN rule allows HTTP Management from "+r.SrcDesc+". "+
					"Use HTTPS only.")
		}
	}
	for _, r := range wideRules(isWAN) {
		add("MEDIUM", "External management allowed from more than 2 IPs",
			"WAN "+r.Service+" from "+r.SrcDesc+" "+
				"("+r.SrcCount.String()+" addresses).")
	}

	// Internal (LAN-side) management from Any
	if lanOpen := openRules(isLAN); len(lanOpen) > 0 {
		svcs := uniqueSorted(lanOpen, func(r *Rule) string { return r.Service })
		add("MEDIUM", "Internal management not limited to specific IPs",
			"Internal zones allow "+strings.Join(svcs, ", ")+
				" from Any source. Limit to 1-2 admin workstation IPs.")
	}

	// SSH specifically
	sshRules := filterRules(mgmt, func(r *Rule) bool {
		return strings.HasPrefix(r.Service, "SSH Management")
	})
	sshOpen := filterRules(sshRules, func(r *Rule) bool { return r.SrcCount.isAny() })
	if len(sshOpen) > 0 {
		add("MEDIUM", "SSH management not limited to a single IP",
			"SSH Management allowed from Any in zones: "+
				strings.Join(uniqueSorted(sshOpen, func(r *Rule) string { return r.SrcZone }), ", "))
	}

	// Exposed external (WAN-inbound) services open to any source
	for _, r := range externalOpenPorts(cfg) {
		if isRed(r) {
			detail := "WAN allows " + r.Service + " -> " + r.DstZone + " " +
				"(" + r.DstObj + ") from ANY source. Restrict to known IPs."
			if r.Comment != "" {
				detail += " [" + r.Comment + "]"
			}
			add("HIGH", "External port open to the Internet (any source)", detail)
		}
	}

	// VPN authentication & MFA
	vpn := cfg.VPN
	vpnActive := vpn.SSLVPN || vpn.L2TP
	hasDirectory := vpn.DirectoryState == "ok"
	hasMFA := vpn.VPNMFA
	if !hasMFA && vpn.MFAUnverified {
		tail := "."
		if vpn.SSLVPN {
			tail = " — SSL VPN is configured."
		}
		add("MEDIUM", "MFA could not be verified from the export",
			"Login authentication = "+vpn.AuthMethod+" to "+
				strings.Join(vpn.RadiusServers, ", ")+". A DUO Authentication Proxy "+
				"or an NPS server with an MFA extension presents to the firewall "+
				"as plain RADIUS, so the export cannot show whether a second "+
				"factor is enforced. Confirm with the RADIUS server owner"+
				tail)
	} else if !hasMFA {
		sev, tail := "MEDIUM", ""
		if vpnActive {
			sev = "HIGH"
		}
		if vpn.SSLVPN {
			tail = " SSL VPN appears configured."
		}
		add(sev,
			"No multi-factor authentication (MFA) configured",
			"No DUO, Entra/SAML, SonicOS one-time password (TOTP / email) on "+
				"the VPN user groups, or RADIUS-MFA detected. Login "+
				"authentication = "+vpn.AuthMethod+"."+
				tail)
	}
	if vpn.DirectoryState == "none" {
		add("MEDIUM", "Authentication not integrated with AD / Entra",
			"No Active Directory / LDAP or Entra ID / SAML integration "+
				"detected; authentication is '"+vpn.AuthMethod+"'. Bank policy "+
				"typically requires directory-backed accounts.")
	} else if vpn.DirectoryState == "review" {
		add("LOW", "Directory behind RADIUS not visible",
			"Users authenticate via RADIUS ("+strings.Join(vpn.RadiusServers, ", ")+
				"); whether that server is backed by Active Directory / Entra ID "+
				"cannot be seen in the export. Confirm it is.")
	}

	// ---- checklist ----
	status := func(ok, review bool) string {
		if review {
			return "REVIEW"
		}
		if ok {
			return "PASS"
		}
		return "FAIL"
	}
	yesno := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	isAnySrc := func(r *Rule) bool { return r.SrcCount.isAny() }

	wanMgmt := filterRules(mgmt, isWAN)
	wanOpen := anyRule(wanMgmt, isAnySrc)
	wanWide := anyRule(wanMgmt, func(r *Rule) bool { return r.SrcCount.intOver(2) })
	lanMgmt := filterRules(mgmt, isLAN)
	lanOpen2 := anyRule(lanMgmt, isAnySrc)

	sshOK := len(sshRules) > 0 && !anyRule(sshRules, isAnySrc)
	for _, r := range sshRules {
		if (isLAN(r) || isWAN(r)) && !(r.SrcCount.Kind == srcInt && r.SrcCount.N == 1) {
			sshOK = false
		}
	}

	sshEv := "all restricted"
	if len(sshOpen) > 0 {
		sshEv = "some allow Any"
	}
	wanEv := "restricted / none"
	if wanOpen {
		wanEv = "WAN mgmt from Any present"
	} else if wanWide {
		wanEv = ">2 IPs allowed"
	}
	lanEv := "restricted"
	if lanOpen2 {
		lanEv = "Internal mgmt from Any present"
	}
	both := hasDirectory && hasMFA
	checklist := []CheckItem{
		{"1. IPS/IDS enabled on " + tz + " (required)",
			status(ipsOn && lanIDP, false),
			"global isIDPEnabled = " + or(cfg.IPSGlobal, "(unset)") + "; " +
				tz + " IPS profile = " + yesno(lanIDP)},
		{"2. Content filtering enabled on " + tz + " (required)",
			status(cfsOn && lanCFS, false),
			"global cfsEnabled = " + or(cfg.CFSGlobal, "(unset)") + "; " +
				tz + " CFS profile = " + yesno(lanCFS)},
		{"3. SSH management enabled & limited to 1 IP",
			status(sshOK, len(sshRules) == 0),
			itoa(len(sshRules)) + " SSH mgmt rule(s); " + sshEv},
		{"4. External (WAN) management limited to 1-2 IPs",
			status(len(wanMgmt) > 0 && !wanOpen && !wanWide, len(wanMgmt) == 0),
			wanEv},
		{"5. Internal management limited to 1-2 IPs",
			status(len(lanMgmt) > 0 && !lanOpen2, len(lanMgmt) == 0),
			lanEv},
		{"6. VPN auth via AD/Entra + MFA",
			status(both, !both && vpn.DirectoryState != "none" &&
				(hasMFA || vpn.MFAUnverified)),
			"auth=" + vpn.AuthMethod + "; directory=" + vpn.Directory + "; " +
				"MFA=" + vpn.MFA},
	}

	// 6. VLAN role coverage
	vlanList := vlansOf(cfg)
	vtext := func(v *Iface) string { // name + comment + zone, so an unnamed
		return lower(v.Name + " " + v.Comment + " " + v.Zone) // VLAN can still match by zone
	}
	var coverage []Coverage
	for _, role := range e.VlanRoles {
		excl := e.roleInfo(role).Exclude
		var matches []*Iface
		for _, v := range vlanList {
			t := vtext(v)
			hit := false
			for _, p := range e.VlanPats[role] {
				if has(t, p) {
					hit = true
					break
				}
			}
			for _, x := range excl {
				if has(t, x) {
					hit = false
					break
				}
			}
			if hit {
				matches = append(matches, v)
			}
		}
		coverage = append(coverage, Coverage{role, matches})
	}
	return checklist, findings, coverage, vlanList
}

// vlanPlanGaps: suggested roles with an id, the ones missing on this
// firewall, and configured VLANs that match no role.
func (e *Engine) vlanPlanGaps(cfg *Config) (planned, missing []string, unclassified []*Iface) {
	_, _, cov, vl := e.analyze(cfg)
	for _, r := range e.VlanRoles {
		if e.roleInfo(r).Vlan != nil {
			planned = append(planned, r)
		}
	}
	for _, c := range cov {
		if containsStr(planned, c.Role) && len(c.Matches) == 0 {
			missing = append(missing, c.Role)
		}
	}
	for _, v := range vl {
		matched := false
		for _, c := range cov {
			if ifaceIn(v, c.Matches) {
				matched = true
				break
			}
		}
		if !matched {
			unclassified = append(unclassified, v)
		}
	}
	return
}

func tooBroad(r *Rule, mx limit) bool {
	return r.SrcCount.isAny() || r.SrcCount.isUnknown() || r.SrcCount.intOver(mx.n)
}

// evaluateCompliance evaluates every compliance rule for one firewall.
// Always emits the same ordered rule set (so the cross-firewall matrix lines
// up). Status: PASS/FAIL/WARN/NA.
func (e *Engine) evaluateCompliance(cfg *Config, unionCats, unionCountries strSet) []*RuleResult {
	tz := e.TrustedZone
	var out []*RuleResult
	rule := func(name, status, detail string) {
		out = append(out, &RuleResult{name, status, detail})
	}
	passIf := func(ok bool) string {
		if ok {
			return "PASS"
		}
		return "FAIL"
	}
	yesno := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	rmgmt := e.section("management")

	zones := zoneMap(cfg)
	lan := zones[tz]
	lanCFS := lan != nil && !inList(lan.CFS, "0", "")
	lanIDP := lan != nil && !inList(lan.IDP, "0", "")
	ipsOn := lower(cfg.IPSGlobal) == "on"
	cfsOn := lower(cfg.CFSGlobal) == "on"
	mgmt := mgmtAllow(cfg)
	ssh := filterRules(mgmt, func(r *Rule) bool {
		return strings.HasPrefix(r.Service, "SSH Management")
	})
	maxm := limitOr(rmgmt, "max_source_ips", 2)

	// LAN content filter + IPS
	rule("Content filtering enabled on "+tz,
		passIf(cfsOn && lanCFS),
		"global cfsEnabled="+or(cfg.CFSGlobal, "unset")+"; "+
			tz+" CFS profile="+yesno(lanCFS))
	rule("IPS/IDS enabled on "+tz,
		passIf(ipsOn && lanIDP),
		"global isIDPEnabled="+or(cfg.IPSGlobal, "unset")+"; "+
			tz+" IPS profile="+yesno(lanIDP))

	// SSH: must be enabled, only on LAN, <= N IPs
	scfg := e.section("ssh")
	allowed := newSet(listOr(scfg, "allowed_zones", "LAN")...)
	allowedLbl := strings.Join(allowed.sorted(), "/")
	maxssh := limitOr(scfg, "max_source_ips", 2)
	rule("SSH management enabled",
		passIf(len(ssh) > 0),
		itoa(len(ssh))+" enabled SSH-management allow rule(s)")
	if len(ssh) == 0 {
		rule("SSH reachable only from "+allowedLbl, "NA",
			"SSH not enabled")
		rule("SSH restricted to <= "+maxssh.text+" IPs", "NA", "SSH not enabled")
	} else {
		badZone := uniqueSorted(
			filterRules(ssh, func(r *Rule) bool { return !allowed.has(r.SrcZone) }),
			func(r *Rule) string { return r.SrcZone })
		detail := "OK"
		if len(badZone) > 0 {
			detail = "also allowed from: " + strings.Join(badZone, ", ")
		}
		rule("SSH reachable only from "+allowedLbl,
			passIf(len(badZone) == 0), detail)
		// Only judge SSH rules in the allowed zone(s); SSH from other zones is
		// a separate rule (must be removed, not merely IP-restricted).
		sshBad := filterRules(ssh, func(r *Rule) bool {
			return allowed.has(r.SrcZone) && tooBroad(r, maxssh)
		})
		detail = "OK"
		if len(sshBad) > 0 {
			var parts []string
			for i, r := range sshBad {
				if i == 5 {
					break
				}
				parts = append(parts, r.SrcZone+": "+r.SrcDesc)
			}
			detail = strings.Join(parts, "; ")
		}
		rule(allowedLbl+" SSH restricted to <= "+maxssh.text+" IPs",
			passIf(len(sshBad) == 0), detail)
	}

	// No unrestricted management access (internal or external)
	anym := filterRules(mgmt, func(r *Rule) bool { return r.SrcCount.isAny() })
	detail := "OK"
	if len(anym) > 0 {
		lbl := uniqueSorted(anym, func(r *Rule) string { return r.SrcZone + " " + r.Service })
		detail = itoa(len(anym)) + " rule(s) allow Any: " +
			runePrefix(strings.Join(lbl, ", "), 220)
	}
	rule("No unrestricted (Any-source) firewall management",
		passIf(len(anym) == 0), detail)

	// External / internal management <= N IPs
	warnOr := func(n, bad int) string {
		if n == 0 {
			return "WARN"
		}
		return passIf(bad == 0)
	}
	wanm := filterRules(mgmt, func(r *Rule) bool { return r.SrcZone == "WAN" })
	wanBad := filterRules(wanm, func(r *Rule) bool { return tooBroad(r, maxm) })
	detail = "OK"
	if len(wanm) == 0 {
		detail = "no WAN management rules"
	} else if len(wanBad) > 0 {
		detail = itoa(len(wanBad)) + " WAN mgmt rule(s) Any/too broad"
	}
	rule("External (WAN) management restricted to <= "+maxm.text+" IPs",
		warnOr(len(wanm), len(wanBad)), detail)
	lanm := filterRules(mgmt, func(r *Rule) bool { return !inList(r.SrcZone, "WAN", "VPN") })
	lanBad := filterRules(lanm, func(r *Rule) bool { return tooBroad(r, maxm) })
	detail = "OK"
	if len(lanm) == 0 {
		detail = "no internal mgmt rules"
	} else if len(lanBad) > 0 {
		detail = itoa(len(lanBad)) + " internal mgmt rule(s) Any/too broad"
	}
	rule("Internal management restricted to <= "+maxm.text+" IPs",
		warnOr(len(lanm), len(lanBad)), detail)

	// Admin interface + SSH may ONLY come from LAN/WAN (never VPN or other VLANs)
	adminZones := newSet(listOr(rmgmt, "admin_allowed_zones", "LAN", "WAN")...)
	// Rules sourced from the datacenter management object ('RT Datacenter',
	// or its legacy 'GMS Addresses' name) are the sanctioned external path.
	offZone := filterRules(mgmt, func(r *Rule) bool {
		return !adminZones.has(r.SrcZone) && !e.isDCRule(r)
	})
	detail = "OK"
	if len(offZone) > 0 {
		lbl := uniqueSorted(offZone, func(r *Rule) string { return r.SrcZone + " -> " + r.Service })
		detail = itoa(len(offZone)) + " rule(s) expose mgmt to " +
			"other zones: " + runePrefix(strings.Join(lbl, ", "), 240)
	}
	rule("Admin/SSH access blocked from VPN & non-"+
		strings.Join(adminZones.sorted(), "/")+" zones",
		passIf(len(offZone) == 0), detail)

	// VPN user isolation: no user-to-user, and LAN cannot initiate to users
	vpnUserZones := e.vpnUserZones()
	var u2uBad []string
	for _, z := range vpnUserZones {
		if zones[z] != nil && zones[z].Intra == "1" {
			u2uBad = append(u2uBad, z)
		}
	}
	detail = "OK — intra-zone communication off"
	if len(u2uBad) > 0 {
		detail = "intra-zone comm ON for: " + strings.Join(u2uBad, ", ")
	}
	rule("VPN user-to-user traffic blocked",
		passIf(len(u2uBad) == 0), detail)
	lanToVPN := e.lanToVPNUsers(cfg)
	detail = "OK"
	if len(lanToVPN) > 0 {
		detail = itoa(len(lanToVPN)) + " " + tz + "->" + strings.Join(vpnUserZones, "/") + " rule(s)"
	}
	rule(tz+" does not initiate to VPN users",
		passIf(len(lanToVPN) == 0), detail)

	// No UNTRUSTED zone allowed INTO the trusted LAN (SSLVPN etc. are trusted)
	trusted := strings.Join(e.trustedZones(), "/")
	inbound := e.untrustedIntoLAN(cfg)
	detail = "OK"
	if len(inbound) > 0 {
		lbl := uniqueSorted(inbound, func(r *Rule) string { return r.SrcZone + " (" + r.Service + ")" })
		detail = "non-trusted access in from: " + runePrefix(strings.Join(lbl, ", "), 240)
	}
	rule("Only trusted zones ("+trusted+") may reach "+tz,
		passIf(len(inbound) == 0), detail)

	// No external ports open to any (except expected VPN listeners)
	extRed := filterRules(externalOpenPorts(cfg), isRed)
	detail = "OK"
	if len(extRed) > 0 {
		detail = itoa(len(extRed)) + " WAN service(s) open to any: " +
			strings.Join(uniqueSorted(extRed, func(r *Rule) string { return r.Service }), ", ")
	}
	rule("No external ports open to any source",
		passIf(len(extRed) == 0), detail)

	// Suggested VLAN plan coverage (review item — WARN, never FAIL)
	planned, missing, unclassified := e.vlanPlanGaps(cfg)
	detail = "all suggested VLAN roles present"
	if len(missing) > 0 {
		detail = itoa(len(missing)) + " of " + itoa(len(planned)) + " suggested roles missing: " +
			strings.Join(missing, ", ")
	}
	if len(unclassified) > 0 {
		var ids []string
		for _, v := range unclassified {
			ids = append(ids, "VLAN "+v.Vlan)
		}
		detail += "; " + itoa(len(unclassified)) + " configured VLAN(s) match no role: " +
			strings.Join(ids, ", ")
	}
	st := "WARN"
	if len(missing) == 0 && len(unclassified) == 0 {
		st = "PASS"
	}
	rule("Suggested VLAN plan coverage", st, detail)

	// Port forwards (inbound NAT) must be restricted to known source IPs
	pfs := portForwards(cfg)
	var pfRed []*PortForward
	for _, f := range pfs {
		if f.Level == "red" {
			pfRed = append(pfRed, f)
		}
	}
	switch {
	case len(pfs) == 0:
		detail = "no port forwards"
	case len(pfRed) == 0:
		detail = "OK — " + itoa(len(pfs)) + " forward(s), all source-restricted"
	default:
		var parts []string
		for _, f := range pfRed {
			parts = append(parts, f.Ports+" -> "+or(f.TargetIPs, f.Target))
		}
		detail = itoa(len(pfRed)) + " of " + itoa(len(pfs)) + " forward(s) open to any source: " +
			runePrefix(strings.Join(parts, ", "), 200)
	}
	rule("Port forwards restricted to known source IPs",
		passIf(len(pfRed) == 0), detail)

	// Branch-to-branch WAN->LAN rules must be pinned to known branch subnets
	wla := e.wanLANAnySource(cfg)
	detail = "OK — no WAN->LAN 'Any' source"
	if len(wla) > 0 {
		detail = itoa(len(wla)) + " WAN->LAN rule(s) accept ANY source"
	}
	rule("Branch (WAN->LAN) rules scoped to known subnets",
		passIf(len(wla) == 0), detail)

	// Firewall must not answer ping from the Internet (internal ping is fine)
	wanping := wanPingRules(cfg)
	detail = "OK — internal ping only"
	if len(wanping) > 0 {
		detail = itoa(len(wanping)) + " WAN Ping rule(s) answer any source"
	}
	rule("No ping response from the Internet (WAN)",
		passIf(len(wanping) == 0), detail)

	// SSL VPN -> MFA required (any accepted kind: DUO, Entra, SonicOS OTP)
	vpn := cfg.VPN
	if vpn.SSLVPN {
		accepted := newSet()
		for _, m := range listOr(e.section("vpn"), "accepted_mfa", "DUO", "Entra", "TOTP") {
			accepted.add(lower(m))
		}
		okKind := false
		for _, k := range vpn.MFAKinds {
			okKind = okKind || accepted.has(lower(k))
		}
		switch {
		case okKind:
			st, detail = "PASS", "SSL VPN on; MFA = "+vpn.MFA
		case vpn.VPNMFA:
			st, detail = "WARN", "SSL VPN on; MFA present ("+vpn.MFA+") but "+
				"not an accepted kind — check policy"
		case vpn.MFAUnverified:
			st, detail = "WARN", "SSL VPN on; MFA "+vpn.MFA
		default:
			st, detail = "FAIL", "SSL VPN on; MFA = "+vpn.MFA
		}
		rule("SSL VPN configured -> MFA required", st, detail)
	} else {
		rule("SSL VPN configured -> MFA required", "NA",
			"SSL VPN not configured on this firewall")
	}
	st = "FAIL"
	if vpn.DirectoryState == "ok" {
		st = "PASS"
	} else if vpn.DirectoryState == "review" {
		st = "WARN"
	}
	rule("VPN authentication integrated with AD/Entra", st,
		"directory = "+vpn.Directory)

	// NSM management implemented: the fleet is managed centrally by NSM from
	// the RT Datacenter. On the firewall that is (1) the GMS/NSM management
	// channel switched on and (2) a management rule sourced from the
	// datacenter object (RT Datacenter, or its legacy 'GMS Addresses' name).
	nsmRequired := true
	if v, ok := e.section("nsm").get("required"); ok {
		nsmRequired = pyTruthy(v)
	}
	dcName := textOr(rmgmt, "external_mgmt_source", "RT Datacenter")
	nsmRules := filterRules(mgmt, e.isDCRule)
	var nsmMissing []string
	if !cfg.GMSEnabled {
		nsmMissing = append(nsmMissing, "GMS/NSM management = off")
	}
	if len(nsmRules) == 0 {
		nsmMissing = append(nsmMissing, "no management rule from "+dcName)
	}
	switch {
	case !nsmRequired:
		st, detail = "NA", "not required by policy"
	case len(nsmMissing) > 0:
		st, detail = "FAIL", strings.Join(nsmMissing, "; ")
	default:
		st = "PASS"
		detail = "GMS/NSM management = on; " + itoa(len(nsmRules)) + " mgmt rule(s) from " +
			strings.Join(uniqueSorted(nsmRules, func(r *Rule) string { return r.SrcObj }), ", ")
	}
	rule("NSM management implemented ("+dcName+")", st, detail)

	// Consistency: match the strictest firewall
	if unionCats != nil {
		missing := unionCats.minus(newSet(firstBlocked(cfg)...))
		detail = "matches"
		if len(missing) > 0 {
			detail = "missing " + itoa(len(missing)) + ": " + strings.Join(missing, ", ")
		}
		rule("Content filter matches strictest firewall",
			passIf(len(missing) == 0), detail)
	}
	if unionCountries != nil {
		missing := unionCountries.minus(newSet(cfg.Geo.BlockedCountries...))
		detail = "matches"
		if len(missing) > 0 {
			detail = "missing " + itoa(len(missing)) + ": " + strings.Join(missing, ", ")
		}
		rule("Geo-blocking matches strictest firewall",
			passIf(len(missing) == 0), detail)
	}
	return out
}

// trustedInbound: enabled rules granting other zones access INTO the
// trusted zone.
func (e *Engine) trustedInbound(cfg *Config) []*Rule {
	return filterRules(cfg.Rules, func(r *Rule) bool {
		return r.Enabled == "1" && r.DstZone == e.TrustedZone && r.SrcZone != e.TrustedZone
	})
}

// wanLANAnySource: enabled WAN -> LAN Allow rules with an 'Any' source.
// These are branch-to-branch paths that must be pinned to the known branch
// subnets.
func (e *Engine) wanLANAnySource(cfg *Config) []*Rule {
	return filterRules(cfg.Rules, func(r *Rule) bool {
		return r.allowOn() && r.SrcZone == "WAN" && r.DstZone == e.TrustedZone &&
			r.SrcCount.isAny()
	})
}

// vpnUserAccess: enabled Allow rules sourced from a VPN-user zone = what
// remote VPN users can reach.
func (e *Engine) vpnUserAccess(cfg *Config) []*Rule {
	zones := e.vpnUserZones()
	return filterRules(cfg.Rules, func(r *Rule) bool {
		return r.allowOn() && containsStr(zones, r.SrcZone)
	})
}

// lanToVPNUsers: enabled Allow rules that let the trusted zone initiate
// connections to a VPN-user zone.
func (e *Engine) lanToVPNUsers(cfg *Config) []*Rule {
	zones := e.vpnUserZones()
	return filterRules(cfg.Rules, func(r *Rule) bool {
		return r.allowOn() && r.SrcZone == e.TrustedZone && containsStr(zones, r.DstZone)
	})
}

// untrustedIntoLAN: enabled Allow rules that let a NON-trusted zone reach
// the trusted LAN, excluding management-service rules (those are handled by
// the management-isolation rule).
func (e *Engine) untrustedIntoLAN(cfg *Config) []*Rule {
	trusted := e.trustedZones()
	return filterRules(cfg.Rules, func(r *Rule) bool {
		return r.allowOn() && r.DstZone == e.TrustedZone &&
			!containsStr(trusted, r.SrcZone) && !has(r.Service, "Management")
	})
}

// trustedOutbound: enabled rules granting the trusted zone access OUT to
// other zones.
func (e *Engine) trustedOutbound(cfg *Config) []*Rule {
	return filterRules(cfg.Rules, func(r *Rule) bool {
		return r.Enabled == "1" && r.SrcZone == e.TrustedZone && r.DstZone != e.TrustedZone
	})
}

// externalOpenPorts: enabled Allow rules sourced from WAN = ports open from
// the Internet.
func externalOpenPorts(cfg *Config) []*Rule {
	return filterRules(cfg.Rules, func(r *Rule) bool {
		return r.allowOn() && r.SrcZone == "WAN"
	})
}

// internalOpenPorts: enabled Allow rules that open a firewall-listening
// service (management or SSL VPN) from an INTERNAL (non-WAN) zone.
func internalOpenPorts(cfg *Config) []*Rule {
	return filterRules(cfg.Rules, func(r *Rule) bool {
		return r.allowOn() && r.SrcZone != "WAN" &&
			(has(r.Service, "Management") || has(r.Service, "SSL VPN") || has(r.Service, "SSLVPN"))
	})
}

// wanPingRules: enabled Allow rules that make the firewall answer ping from
// the WAN (Internet). Internal (LAN) ping is intentionally left alone.
func wanPingRules(cfg *Config) []*Rule {
	return filterRules(cfg.Rules, func(r *Rule) bool {
		return r.allowOn() && r.SrcZone == "WAN" && has(r.Service, "Ping")
	})
}

// ifaceName: interface name for a NAT policy's interface index
// (” / -1 = Any).
func ifaceName(cfg *Config, idx string) string {
	if inList(idx, "", "-1") {
		return "Any"
	}
	for _, x := range cfg.Interfaces {
		if itoa(x.Idx) == idx {
			return x.Name
		}
	}
	return "interface " + idx
}

// objIPs: comma-joined IPs/networks for an address object or group; ""
// when the name does not resolve (e.g. an interface-IP placeholder).
func objIPs(cfg *Config, name string) string {
	var out []string
	for _, x := range resolveIPs(name, cfg.Addr, cfg.Groups, nil) {
		if x == "" || strings.HasPrefix(x, "0.0.0.0") {
			continue
		}
		out = append(out, fmtNet(x))
	}
	return strings.Join(out, ", ")
}

// portForwards lists inbound NAT policies that publish an internal host on a
// public IP (destination translated, no source translation — loopback /
// outbound policies are excluded). Level is a traffic light: red = open to
// any source, orange = restricted but broad / via the NAT source only,
// green = restricted to 1-2 IPs, gray = no WAN access rule admits it.
func portForwards(cfg *Config) []*PortForward {
	var out []*PortForward
	for _, p := range cfg.Nat {
		if p.Enabled != "1" {
			continue
		}
		td, od := p.TransDst, p.OrigDst
		if td == "" || td == "Original" || od == "" || od == "Original" {
			continue
		}
		if !inList(p.TransSrc, "", "Original") {
			continue // loopback / source-NAT policy
		}
		svc := or(p.OrigSvc, "Any")
		ports := servicePorts(cfg, svc, nil)

		// Does the access rule's service admit the forwarded service?
		covers := func(ruleSvc string) bool {
			if ruleSvc == svc || ruleSvc == "Any" || svc == "Any" {
				return true
			}
			if len(ports) == 0 {
				return false
			}
			rp := newSet(servicePorts(cfg, ruleSvc, nil)...)
			for _, x := range ports {
				if !rp.has(x) {
					return false
				}
			}
			return true
		}
		// the admitting rule: WAN -> internal zone, destination = the public
		// or the translated object, service covering the forward
		rules := filterRules(cfg.Rules, func(r *Rule) bool {
			return r.allowOn() && r.SrcZone == "WAN" && !inList(r.DstZone, "", "WAN") &&
				(r.DstObj == od || r.DstObj == td) && covers(r.Service)
		})
		natSrc := p.OrigSrc
		natRestricted := natSrc != "" && lower(natSrc) != "any"
		ruleOpen, broad := false, false
		for _, r := range rules {
			if r.SrcCount.isAny() {
				ruleOpen = true
			} else if r.SrcCount.isUnknown() || r.SrcCount.intOver(2) {
				broad = true
			}
		}
		var level, restr string
		switch {
		case len(rules) == 0:
			level = "gray"
			restr = "no WAN access rule admits it — forward not reachable"
			if natRestricted {
				restr += " (NAT source " + natSrc + ")"
			}
		case ruleOpen && !natRestricted:
			level, restr = "red", "Any (UNRESTRICTED)"
		default:
			level = "green"
			if broad || ruleOpen {
				level = "orange"
			}
			srcs := uniqueSorted(
				filterRules(rules, func(r *Rule) bool { return !r.SrcCount.isAny() }),
				func(r *Rule) string { return r.SrcDesc })
			if natRestricted {
				srcs = append(srcs, "NAT source "+natSrc)
			}
			restr = "restricted to: " + strings.Join(srcs, "; ")
		}
		transSvc := ""
		if !inList(p.TransSvc, "", "Original") {
			transSvc = p.TransSvc
		}
		out = append(out, &PortForward{
			Name: p.Name, Comment: p.Comment,
			Service: svc, Ports: or(strings.Join(ports, ", "), svc),
			Iface:  ifaceName(cfg, p.SrcIface),
			Public: od, PublicIPs: objIPs(cfg, od),
			Target: td, TargetIPs: objIPs(cfg, td),
			TransSvc: transSvc,
			Rules:    rules, Restriction: restr, Level: level,
		})
	}
	return out
}

// compliance is the traffic-light verdict for an open-port rule.
// green = restricted to 1-2 IPs; orange = restricted-but-broad / cleartext /
// expected VPN listener; red = open to any source (no IP restriction).
func compliance(r *Rule) (string, string) {
	c := r.SrcCount
	svc := r.Service
	cleartext := strings.HasPrefix(svc, "HTTP Management")
	isMgmt := has(svc, "Management")
	// VPN / IPSec listeners must accept connections from any remote IP -> orange
	vpnListener := has(svc, "IKE") || has(svc, "SSL VPN") || has(svc, "SSLVPN") ||
		has(svc, "SonicpointN") || has(svc, "NAT-T")
	if c.isAny() { // Any source
		if isMgmt {
			return "red", "OPEN mgmt — any source"
		}
		if vpnListener {
			return "orange", "open (VPN listener — expected)"
		}
		return "red", "OPEN — any source"
	}
	if cleartext {
		return "orange", "cleartext HTTP mgmt"
	}
	if c.isUnknown() { // named object / group, not counted
		return "orange", "restricted (named object)"
	}
	if c.N <= 2 {
		return "green", "restricted (" + c.String() + " IP)"
	}
	return "orange", "restricted (" + c.String() + " IPs)"
}

func isRed(r *Rule) bool {
	color, _ := compliance(r)
	return color == "red"
}

// colorRank sorts worst-first: red, orange, green.
func colorRank(color string) int {
	switch color {
	case "red":
		return 0
	case "orange":
		return 1
	case "green":
		return 2
	}
	return 3
}

func sortRulesStable(rules []*Rule, less func(a, b *Rule) bool) []*Rule {
	out := append([]*Rule(nil), rules...)
	sort.SliceStable(out, func(i, j int) bool { return less(out[i], out[j]) })
	return out
}
