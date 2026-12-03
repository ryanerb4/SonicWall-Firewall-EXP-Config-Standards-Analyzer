package main

// Shared report chrome + the Differences report.

import (
	"sort"
	"strings"
)

func reportPage(title, subtitle, body string) string {
	return "<!doctype html><meta charset='utf-8'><title>" + esc(title) + "</title>" +
		reportCSS + "<header>" +
		"<div style='font-size:11px;letter-spacing:2.5px;font-weight:700;" +
		"color:#9fc3ec;margin-bottom:6px'>AUDITHAT.COM</div>" +
		"<h1>" + esc(title) + "</h1>" +
		"<div class='sub'>" + esc(subtitle) + "</div></header><main>" + body + "</main>"
}

func onoff(v string) string {
	if inList(lower(v), "on", "1") {
		return "<span class='on'>on</span>"
	}
	return "<span class='off'>off</span>"
}

// label prefers the configured firewall name; falls back to serial.
func label(cfg *Config) string {
	if cfg.FwName != "" && cfg.FwName != "(unnamed)" {
		return cfg.FwName + " (" + cfg.Model + ")"
	}
	return or(cfg.Model, "?") + " · " + or(cfg.Serial, cfg.Source)
}

// fwHeaders is one <th> per firewall.
func fwHeaders(configs []*Config) string {
	var b strings.Builder
	for _, c := range configs {
		b.WriteString("<th>" + esc(label(c)) + "</th>")
	}
	return b.String()
}

// diffClass highlights a row whose cells are not all the same.
func diffClass(vals []string) string {
	if distinct(vals) > 1 {
		return " class='diff'"
	}
	return ""
}

func onOffWord(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func yesNoWord(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func joinEsc(items []string, sep string) string {
	out := make([]string, len(items))
	for i, x := range items {
		out[i] = esc(x)
	}
	return strings.Join(out, sep)
}

// shownPorts lists up to 8 ports, with an ellipsis when there are more.
func shownPorts(ports []string) string {
	if len(ports) > 8 {
		return strings.Join(ports[:8], ", ") + "&hellip;"
	}
	return strings.Join(ports, ", ")
}

func portForwardsTable(pfs []*PortForward) string {
	cls := map[string]string{"red": "fail", "orange": "review", "green": "pass", "gray": "muted"}
	var b strings.Builder
	b.WriteString("<table><tr><th>Service / port(s)</th><th>Inbound interface</th>" +
		"<th>Public IP</th><th>Forwards to (internal)</th>" +
		"<th>Source restriction</th><th>NAT policy</th></tr>")
	for _, f := range pfs {
		pub := esc(f.Public)
		if f.PublicIPs != "" {
			pub = "<b>" + esc(f.PublicIPs) + "</b> <small>(" + esc(f.Public) + ")" +
				"</small>"
		}
		tgt := esc(f.Target)
		if f.TargetIPs != "" {
			tgt = "<b>" + esc(f.TargetIPs) + "</b> <small>(" + esc(f.Target) + ")" +
				"</small>"
		}
		if f.TransSvc != "" {
			tgt += "<br><small>port remapped to " + esc(f.TransSvc) + "</small>"
		}
		svc := "<b>" + esc(f.Ports) + "</b>"
		if f.Ports != f.Service {
			svc += " <small>(" + esc(f.Service) + ")</small>"
		}
		nm := esc(f.Name)
		if f.Comment != "" {
			nm += "<br><small class='muted'>" + esc(f.Comment) + "</small>"
		}
		via := ""
		for i, r := range f.Rules {
			if i == 3 {
				break
			}
			via += "<br><small class='muted'>via rule: " + esc(r.SrcZone) + " -> " +
				esc(r.DstZone) + " | " + esc(r.Service) + " | source " +
				esc(or(r.SrcObj, "Any")) + "</small>"
		}
		b.WriteString("<tr><td>" + svc + "</td><td>" + esc(f.Iface) + "</td><td>" + pub + "</td>" +
			"<td>" + tgt + "</td><td><span class='" + cls[f.Level] + "'>" +
			esc(f.Restriction) + "</span>" + via + "</td><td>" + nm + "</td></tr>")
	}
	b.WriteString("</table>")
	return b.String()
}

// addrHTML shows an address object as its IPs with the object name.
func addrHTML(cfg *Config, name string) string {
	if ips := objIPs(cfg, name); ips != "" {
		return "<b>" + esc(ips) + "</b> <small>(" + esc(name) + ")</small>"
	}
	return "<b>" + esc(name) + "</b>"
}

var fwListeners = []string{"Management", "IKE", "SSL VPN", "SSLVPN", "Ping",
	"NAT-T", "SonicpointN"}

// exposureNAT returns (internal address plain, internal address html, note)
// for one WAN-inbound rule. The plain address is "" when no internal server
// is involved.
func exposureNAT(cfg *Config, r *Rule) (string, string, string) {
	svc, dst := r.Service, r.DstObj
	if r.DstZone == "VPN" {
		return "", "&mdash;",
			"site-to-site VPN tunnel route — traffic arrives " +
				"inside the encrypted tunnel"
	}
	for _, x := range fwListeners {
		if has(svc, x) {
			return "", "&mdash;",
				"answered by the firewall itself (its own listener)"
		}
	}
	var nats []*NatPolicy
	for _, p := range cfg.Nat {
		if p.Enabled == "1" && p.TransDst != "" {
			nats = append(nats, p)
		}
	}
	forward := func(p *NatPolicy) (string, string, string) {
		return or(objIPs(cfg, p.TransDst), p.TransDst),
			addrHTML(cfg, p.TransDst),
			"NAT port-forward to this internal server"
	}
	for _, p := range nats { // exact service match on the forward
		if p.OrigDst == dst && inList(p.OrigSvc, svc, "", "Any") {
			return forward(p)
		}
	}
	for _, p := range nats { // rule written against the private obj
		if p.TransDst == dst {
			return or(objIPs(cfg, dst), dst),
				addrHTML(cfg, dst),
				"internal server — published at " +
					esc(or(p.OrigDst, "any WAN IP")) + " for " +
					"service " + esc(or(p.OrigSvc, "Any"))
		}
	}
	for _, p := range nats { // same public IP, other service name
		if p.OrigDst == dst {
			return forward(p)
		}
	}
	return "", "<span class='fail'>none</span>",
		"no NAT forward found — nothing is published behind " +
			"this rule (likely leftover; verify &amp; remove)"
}

// exposureCell returns (html, plain text) for one firewall's rules on one
// row of the external-exposure table.
func exposureCell(cfg *Config, rules []*Rule, showSvc bool) (string, string) {
	if len(rules) == 0 {
		return "<span class='muted'>—</span>", "—"
	}
	klass := map[string]string{"red": "fail", "orange": "review", "green": "pass"}
	var parts strings.Builder
	var plain []string
	for _, r := range rules {
		color, text := compliance(r)
		ips := objIPs(cfg, r.DstObj)
		obj := or(r.DstObj, "Any")
		zone := ""
		if r.DstZone != "" {
			zone = " &middot; " + esc(r.DstZone)
		}
		dst := esc(obj) + "<small>" + zone + "</small>"
		if ips != "" {
			dst = esc(ips) + " <small>" + esc(obj) + zone + "</small>"
		}
		src := r.SrcObj
		if r.SrcObj == "Any" {
			src = "Any (entire Internet)"
		}
		_, natAddr, notes := exposureNAT(cfg, r)
		if r.Comment != "" {
			notes += "; rule comment: &ldquo;" + esc(r.Comment) + "&rdquo;"
		}
		svcLine := ""
		if showSvc {
			svcLine = "<b>Service:</b> " + esc(r.Service)
			if sp := strings.Join(servicePorts(cfg, r.Service, nil), ", "); sp != "" {
				svcLine += " <small>(" + esc(sp) + ")</small>"
			}
			svcLine += "<br>"
		}
		cls, ok := klass[color]
		if !ok {
			cls = "review"
		}
		parts.WriteString(
			"<div style='margin:2px 0 10px'>" + svcLine +
				"<b>Source:</b> " + esc(src) + " &mdash; " +
				"<span class='" + cls + "'>" + esc(text) +
				"</span><br>" +
				"<b>Destination:</b> " + dst + "<br>" +
				"<b>Internal NAT address:</b> " + natAddr + "<br>" +
				"<b>Notes:</b> <small>" + notes + "</small></div>")
		plain = append(plain, r.Service+" "+or(ips, obj)+" "+text+" "+
			r.SrcObj)
	}
	sort.Strings(plain)
	return parts.String(), strings.Join(plain, "; ")
}

func (e *Engine) buildDifferences(configs []*Config) string {
	var b strings.Builder
	w := func(parts ...string) {
		for _, p := range parts {
			b.WriteString(p)
		}
	}
	heads := fwHeaders(configs)

	// device summary
	w("<h2>Device summary</h2><table><tr><th>Item</th>", heads, "</tr>")
	type row struct {
		name string
		fn   func(*Config) string
	}
	rows := []row{
		{"Firewall name", func(c *Config) string { return c.FwName }},
		{"Licensed to", func(c *Config) string { return or(c.Lic.Friendly, "—") }},
		{"Model", func(c *Config) string { return c.Model }},
		{"Serial", func(c *Config) string { return c.Serial }},
		{"Firmware build", func(c *Config) string { return c.Build }},
		{"Global IPS/IDS", func(c *Config) string { return onoff(c.IPSGlobal) }},
		{"Global Content Filter", func(c *Config) string { return onoff(c.CFSGlobal) }},
		{"# Zones", func(c *Config) string { return itoa(len(c.Zones)) }},
		{"# VLAN sub-interfaces", func(c *Config) string { return itoa(len(vlansOf(c))) }},
	}
	// table row whose cells are shown as-is (raw) or escaped
	tableRow := func(name string, vals []string, raw bool) {
		cls := diffClass(vals)
		w("<tr><td>", esc(name), "</td>")
		for _, v := range vals {
			if !raw {
				v = esc(v)
			}
			w("<td", cls, ">", v, "</td>")
		}
		w("</tr>")
	}
	each := func(fn func(*Config) string) []string {
		vals := make([]string, len(configs))
		for i, c := range configs {
			vals[i] = fn(c)
		}
		return vals
	}
	for _, r := range rows {
		tableRow(r.name, each(r.fn), true)
	}
	w("</table><small>Highlighted rows differ between firewalls.</small>")

	// zone security matrix
	w("<h2>Per-zone security services</h2>" +
		"<small>0 = disabled / no profile. Cells highlighted where the " +
		"firewalls differ for that zone.</small>")
	var zoneNames []string
	for _, c := range configs {
		for _, z := range c.Zones {
			if !containsStr(zoneNames, z.Name) {
				zoneNames = append(zoneNames, z.Name)
			}
		}
	}
	zmaps := make([]map[string]*Zone, len(configs))
	for i, c := range configs {
		zmaps[i] = zoneMap(c)
	}
	for _, f := range []struct {
		lbl string
		get func(*Zone) string
	}{
		{"Content Filter", func(z *Zone) string { return z.CFS }},
		{"IPS/IDP", func(z *Zone) string { return z.IDP }},
		{"Intra-zone comm", func(z *Zone) string { return z.Intra }},
	} {
		w("<h3 style='font-size:13px;margin:14px 0 4px'>", f.lbl, "</h3>"+
			"<table><tr><th>Zone</th>", heads, "</tr>")
		for _, zn := range zoneNames {
			vals := make([]string, len(zmaps))
			for i, m := range zmaps {
				vals[i] = "—"
				if z := m[zn]; z != nil {
					vals[i] = f.get(z)
				}
			}
			tableRow(zn, vals, false)
		}
		w("</table>")
	}

	// Suggested VLAN plan vs each firewall
	w("<h2>Expected VLAN roles (suggested VLAN plan)</h2>"+
		"<small>Which firewall has which role; cells show the configured "+
		"VLAN. Details and segmentation guidance are in Findings.</small>"+
		"<table><tr><th>Suggested VLAN</th><th>Role</th>", heads, "</tr>")
	covByFw := make([]map[string][]*Iface, len(configs))
	for i, c := range configs {
		_, _, cov, _ := e.analyze(c)
		covByFw[i] = map[string][]*Iface{}
		for _, cv := range cov {
			covByFw[i][cv.Role] = cv.Matches
		}
	}
	for _, role := range e.VlanRoles {
		sid := e.roleInfo(role).Vlan
		cells := ""
		for _, cov := range covByFw {
			m := cov[role]
			if len(m) == 0 {
				cells += "<td class='muted'>—</td>"
				continue
			}
			descs := make([]string, len(m))
			for i, v := range m {
				descs[i] = esc("VLAN " + v.Vlan + " (" + or(v.Comment, v.Name) + ")")
			}
			cells += "<td class='pass'>" + strings.Join(descs, "<br>") + "</td>"
		}
		sidTD := "—"
		if sid != nil {
			sidTD = esc(pyStr(sid))
		}
		w("<tr><td>", sidTD, "</td>"+
			"<td><b>", esc(role), "</b></td>", cells, "</tr>")
	}
	w("</table>")

	// VLAN inventory
	w("<h2>VLAN inventory</h2>")
	for _, c := range configs {
		vs := vlansOf(c)
		w("<div class='card'><h3>", esc(label(c)), "</h3>")
		if len(vs) == 0 {
			w("<p class='muted'>No VLAN sub-interfaces on this firewall." +
				"</p></div>")
			continue
		}
		w("<table><tr><th>VLAN</th><th>Interface</th><th>Name / comment" +
			"</th><th>IP</th></tr>")
		sorted := append([]*Iface(nil), vs...)
		sort.SliceStable(sorted, func(i, j int) bool {
			return atoiLoose(sorted[i].Vlan) < atoiLoose(sorted[j].Vlan)
		})
		for _, v := range sorted {
			cname := or(esc(v.Comment), "<span class='muted'>(no name)</span>")
			w("<tr><td>", esc(v.Vlan), "</td><td>", esc(v.Name), "</td>"+
				"<td>", cname, "</td><td>", esc(v.IP), "</td></tr>")
		}
		w("</table></div>")
	}

	// Port forwards (inbound NAT), per firewall
	w("<h2>Port forwards (inbound NAT)</h2><small>NAT policies that " +
		"publish an internal host on a public IP — the port, inbound " +
		"interface, internal target and whether the Internet source is " +
		"restricted.</small>")
	for _, c := range configs {
		pfs := portForwards(c)
		w("<div class='card'><h3>", esc(label(c)), "</h3>")
		if len(pfs) == 0 {
			w("<p class='pass'>&#10004; No port forwards.</p></div>")
			continue
		}
		w(portForwardsTable(pfs), "</div>")
	}

	// management posture
	w("<h2>Management access posture</h2>"+
		"<small>Enabled 'Allow' management rules, by source zone. "+
		"'Any' = unrestricted.</small><table><tr><th>Source zone</th>"+
		"<th>Service</th>", heads, "</tr>")
	type combo struct{ zone, service string }
	var combos []combo
	per := make([]map[combo]strSet, len(configs))
	for i, c := range configs {
		seen := map[combo]strSet{}
		for _, r := range c.MgmtRules {
			if r.allowOn() {
				key := combo{r.SrcZone, r.Service}
				if seen[key] == nil {
					seen[key] = newSet()
				}
				seen[key].add(r.SrcDesc)
				known := false
				for _, k := range combos {
					if k == key {
						known = true
						break
					}
				}
				if !known {
					combos = append(combos, key)
				}
			}
		}
		per[i] = seen
	}
	for _, key := range combos {
		vals := make([]string, len(per))
		for i, seen := range per {
			vals[i] = "—"
			if srcs := seen[key]; len(srcs) > 0 {
				vals[i] = strings.Join(srcs.sorted(), ", ")
			}
		}
		cls := diffClass(vals)
		w("<tr><td>", esc(key.zone), "</td><td>", esc(key.service), "</td>")
		for _, v := range vals {
			w("<td", cls, ">", esc(v), "</td>")
		}
		w("</tr>")
	}
	w("</table>")

	// External access exposure (WAN-inbound open ports)
	w("<h2>External access exposure</h2>"+
		"<small>Everything that answers traffic from the Internet "+
		"(including ping): each service, who is allowed to connect, "+
		"and where the traffic actually lands — the internal server it "+
		"forwards to (from the NAT policies), the firewall's own "+
		"listener, or a VPN tunnel route. "+
		"<span class='fail'>Red</span> = open to the entire Internet; "+
		"<span class='review'>orange</span> = limited but review; "+
		"<span class='pass'>green</span> = locked to 1&ndash;2 source "+
		"IPs. Cells highlighted where the firewalls differ.</small>"+
		"<table><tr><th>Service / port</th>", heads, "</tr>")

	// group rows: tunnel routes together; rules that publish the SAME
	// internal server together (whatever their service names); the rest
	// by service name
	var esvcs []string
	eper := make([]map[string][]*Rule, len(configs))
	for i, c := range configs {
		seen := map[string][]*Rule{}
		for _, r := range externalOpenPorts(c) {
			key := r.Service
			if r.DstZone == "VPN" {
				key = "Site-to-site VPN"
			} else if plainAddr, _, _ := exposureNAT(c, r); plainAddr != "" {
				key = "srv:" + plainAddr
			}
			seen[key] = append(seen[key], r)
			if !containsStr(esvcs, key) {
				esvcs = append(esvcs, key)
			}
		}
		eper[i] = seen
	}
	expRank := func(svc string) int {
		worst := 3
		for _, seen := range eper {
			for _, r := range seen[svc] {
				color, _ := compliance(r)
				if rk := colorRank(color); rk < worst {
					worst = rk
				}
			}
		}
		return worst
	}

	anySvc := func(subs ...string) bool {
		for _, s := range esvcs {
			for _, sub := range subs {
				if has(s, sub) {
					return true
				}
			}
		}
		return false
	}
	if len(esvcs) == 0 {
		w("<tr><td colspan='", itoa(1+len(configs)), "' class='muted'>"+
			"No enabled WAN-inbound Allow rules on any firewall."+
			"</td></tr></table>")
	} else {
		ordered := append([]string(nil), esvcs...)
		sort.SliceStable(ordered, func(i, j int) bool {
			ri, rj := expRank(ordered[i]), expRank(ordered[j])
			if ri != rj {
				return ri < rj
			}
			return lower(ordered[i]) < lower(ordered[j])
		})
		for _, svc := range ordered {
			isSrv := strings.HasPrefix(svc, "srv:")
			var disp string
			var ports []string
			if isSrv {
				// merged row: everything published for one internal server
				var names []string
				for i, cfg2 := range configs {
					for _, r := range eper[i][svc] {
						if !containsStr(names, r.Service) {
							names = append(names, r.Service)
						}
						for _, p := range servicePorts(cfg2, r.Service, nil) {
							if !containsStr(ports, p) {
								ports = append(ports, p)
							}
						}
					}
				}
				disp = "Published server<br><b>" + esc(svc[4:]) + "</b>" +
					"<br><small>via: " + esc(strings.Join(names, ", ")) + "</small>"
			} else {
				disp = esc(svc)
				switch {
				case svc == "Site-to-site VPN":
					disp += " <small>(encrypted IPsec tunnel &mdash; " +
						"rule service: Any)</small>"
				case has(svc, "IKE") || has(svc, "NAT-T"):
					disp += " <small>(IPsec VPN)</small>"
				case has(svc, "SSL VPN") || has(svc, "SSLVPN"):
					disp += " <small>(SSL VPN)</small>"
				case has(svc, "L2TP"):
					disp += " <small>(L2TP VPN)</small>"
				}
				for _, c := range configs { // first firewall that resolves
					for _, p := range servicePorts(c, svc, nil) {
						if !containsStr(ports, p) {
							ports = append(ports, p)
						}
					}
					if len(ports) > 0 {
						break
					}
				}
			}
			if len(ports) > 0 {
				disp += "<br><small>" + esc(shownPorts(ports)) + "</small>"
			}
			htmls := make([]string, len(configs))
			plains := make([]string, len(configs))
			for i, cfg := range configs {
				htmls[i], plains[i] = exposureCell(cfg, eper[i][svc], isSrv)
			}
			cls := diffClass(plains)
			w("<tr><td>", disp, "</td>")
			for _, h := range htmls {
				w("<td", cls, ">", h, "</td>")
			}
			w("</tr>")
		}
		// SSL VPN is a server setting, not an access rule — always show it
		if !anySvc("SSL VPN", "SSLVPN") {
			cells := make([]string, len(configs))
			for i, c := range configs {
				v := c.VPN
				if v.SSLVPN {
					pool := ""
					if v.SSLVPNPool != "" {
						pool = ", client pool " + v.SSLVPNPool
					}
					cells[i] = "<span class='review'>server configured</span> " +
						"<small>port " + esc(or(v.SSLVPNPort, "?")) +
						esc(pool) + " — no WAN-inbound listener rule in " +
						"this export; verify which zones/interfaces it is " +
						"enabled on</small>"
				} else {
					cells[i] = "<span class='pass'>not configured</span> " +
						"<small>— no remote-access SSL VPN server " +
						"on this firewall</small>"
				}
			}
			cls := diffClass(cells)
			w("<tr><td>SSL VPN <small>(remote access)</small></td>")
			for _, h := range cells {
				w("<td", cls, ">", h, "</td>")
			}
			w("</tr>")
		}
		// ping is checked even when closed, so the report shows it was
		if !anySvc("Ping") {
			w("<tr><td>Ping (ICMP)</td>"+
				"<td colspan='", itoa(len(configs)), "'><span class='pass'>"+
				"not allowed</span> <small>— no firewall responds to "+
				"ping from the Internet (as it should be)</small></td>"+
				"</tr>")
		}
		w("</table>")
	}

	// VPN authentication & MFA
	w("<h2>VPN Authentication &amp; MFA</h2>"+
		"<small>Directory (AD/Entra) integration and multi-factor status. "+
		"Cells highlighted where the firewalls differ.</small>"+
		"<table><tr><th>Item</th>", heads, "</tr>")
	dash := func(items []string) string { return or(strings.Join(items, ", "), "—") }
	for _, r := range []struct {
		name string
		fn   func(*VPNAuth) string
	}{
		{"SSL VPN configured", func(v *VPNAuth) string { return yesNoWord(v.SSLVPN) }},
		{"L2TP VPN", func(v *VPNAuth) string { return onOffWord(v.L2TP) }},
		{"Login auth method", func(v *VPNAuth) string { return v.AuthMethod }},
		{"Directory integration", func(v *VPNAuth) string { return v.Directory }},
		{"RADIUS servers", func(v *VPNAuth) string { return dash(v.RadiusServers) }},
		{"LDAP/AD domains", func(v *VPNAuth) string { return dash(v.LDAPServers) }},
		{"Entra / SAML", func(v *VPNAuth) string { return yesNoWord(v.SAML) }},
		{"DUO detected", func(v *VPNAuth) string { return yesNoWord(v.Duo) }},
		{"SonicOS one-time passwords (groups)",
			func(v *VPNAuth) string { return dash(v.OTPGroups) }},
		{"Admin login TOTP", func(v *VPNAuth) string { return onOffWord(v.AdminTOTP) }},
		{"MFA in use", func(v *VPNAuth) string { return v.MFA }},
	} {
		fn := r.fn
		tableRow(r.name, each(func(c *Config) string { return fn(c.VPN) }), false)
	}
	w("</table>")

	// Local user accounts
	w("<h2>Local users</h2>" +
		"<small>User accounts stored on the firewall itself — enabled " +
		"state, management (admin) login, VPN access and group " +
		"membership. Directory (LDAP/AD/Entra) accounts are not part of " +
		"the EXP export.</small>")
	yn := func(v *bool) string {
		if v == nil {
			return "<span class='muted'>—</span>"
		}
		if *v {
			return "<span class='pill green'>yes</span>"
		}
		return "<span class='muted'>no</span>"
	}
	for _, c := range configs {
		users := c.LocalUsers
		w("<div class='card'><h3>", esc(label(c)), "</h3>")
		if len(users) == 0 {
			w("<p class='muted'>No local user accounts in this " +
				"export.</p></div>")
			continue
		}
		w("<table><tr><th>User</th><th>Status</th>" +
			"<th>Admin / mgmt login</th><th>VPN access</th>" +
			"<th>Member of</th></tr>")
		sorted := append([]*LocalUser(nil), users...)
		sort.SliceStable(sorted, func(i, j int) bool {
			a, b := sorted[i], sorted[j]
			if a.Builtin != b.Builtin {
				return a.Builtin
			}
			return lower(a.Name) < lower(b.Name)
		})
		for _, u := range sorted {
			nm := "<b>" + esc(u.Name) + "</b>"
			if u.Builtin {
				nm += " <span class='pill gray'>built-in</span>"
			} else if u.Comment != "" {
				nm += "<br><small>" + esc(u.Comment) + "</small>"
			}
			status := "<span class='pill red'>disabled</span>"
			if u.Enabled {
				status = "<span class='pill green'>enabled</span>"
			}
			admin := u.Admin
			member := or(joinEsc(u.MemberOf, ", "), "<span class='muted'>—</span>")
			w("<tr><td>", nm, "</td><td>", status, "</td>"+
				"<td>", yn(&admin), "</td><td>", yn(u.VPN), "</td><td>", member, "</td></tr>")
		}
		w("</table></div>")
	}

	// Licenses & VPN license counts
	w("<h2>Security &amp; VPN licenses</h2>"+
		"<small>VPN license counts (used / max) and security-service "+
		"license status. Cells highlighted where firewalls differ.</small>"+
		"<table><tr><th>License</th>", heads, "</tr>")
	licCell := func(c *Config, code string) string {
		s := c.Lic.Services[code]
		if s == nil {
			return "—"
		}
		if inList(code, "VPNSSL", "VPNC") {
			return s.Count + " / " + s.Max + " (" + s.Status + ")"
		}
		if s.Exp != "" {
			return s.Status + " — exp " + s.Exp
		}
		return s.Status
	}
	licRows := [][2]string{{"SSL VPN (used/max)", "VPNSSL"},
		{"Global VPN Client (used/max)", "VPNC"}}
	for _, lc := range licenseCodes {
		if !inList(lc[0], "VPNSSL", "VPNC") {
			licRows = append(licRows, [2]string{lc[1], lc[0]})
		}
	}
	for _, lr := range licRows {
		code := lr[1]
		tableRow(lr[0], each(func(c *Config) string { return licCell(c, code) }), false)
	}
	w("</table>")

	// Content filter & Geo-IP comparison
	w("<h2>Content filter &amp; Geo-IP</h2><table><tr><th>Item</th>", heads, "</tr>")
	for _, r := range []row{
		{"CFS blocked categories (count)",
			func(c *Config) string { return itoa(len(firstBlocked(c))) }},
		{"Geo-IP enforcement", func(c *Config) string { return onOffWord(c.Geo.Enforcement) }},
		{"Geo blocked countries (count)",
			func(c *Config) string { return itoa(c.Geo.BlockedCount) }},
		{"Block unknown IPs", func(c *Config) string { return onOffWord(c.Geo.BlockUnknown) }},
		{"Botnet filtering", func(c *Config) string { return onOffWord(c.Geo.Botnet) }},
	} {
		tableRow(r.name, each(r.fn), false)
	}
	catSets := make([]strSet, len(configs))
	geoSets := make([]strSet, len(configs))
	for i, c := range configs {
		catSets[i] = newSet(firstBlocked(c)...)
		geoSets[i] = newSet(c.Geo.BlockedCountries...)
	}
	unionOf := func(sets []strSet) []string {
		u := newSet()
		for _, s := range sets {
			for x := range s {
				u.add(x)
			}
		}
		return u.sorted()
	}
	// which categories differ between firewalls
	if len(configs) > 1 {
		var only []string
		for _, cat := range unionOf(catSets) {
			var who []string
			for i, s := range catSets {
				if s.has(cat) {
					who = append(who, label(configs[i]))
				}
			}
			if len(who) != len(catSets) {
				only = append(only, cat+" ("+strings.Join(who, ", ")+")")
			}
		}
		w("</table>")
		if len(only) > 0 {
			w("<p><b>Categories blocked on some but not all firewalls:"+
				"</b><br>", joinEsc(only, "<br>"), "</p>")
		} else {
			w("<p class='muted'>All firewalls block the same content " +
				"filter categories.</p>")
		}
	} else {
		w("</table>")
	}

	// ---- side-by-side matrices: filters & geo-blocking per firewall ----
	comparisonMatrix := func(heading, col1 string, perFw []strSet) {
		union := unionOf(perFw)
		if len(union) == 0 {
			return
		}
		var consistent, differing []string
		for _, it := range union {
			all := true
			for _, s := range perFw {
				all = all && s.has(it)
			}
			if all {
				consistent = append(consistent, it)
			} else {
				differing = append(differing, it)
			}
		}
		pill := "orange"
		if len(differing) == 0 {
			pill = "green"
		}
		// differing rows first so the inconsistencies are obvious
		w("<h3 style='font-size:14px;margin-top:18px'>", esc(heading), " "+
			"<span class='pill ", pill, "'>",
			itoa(len(differing)), " differ</span></h3>"+
				"<table><tr><th>"+esc(col1)+"</th>", heads, "</tr>")
		for n, it := range append(differing, consistent...) {
			cells := ""
			for _, s := range perFw {
				sym := "<span class='sym-red'>&#10008;</span>"
				if s.has(it) {
					sym = "<span class='sym-green'>&#10004;</span>"
				}
				cells += "<td style='text-align:center;font-size:16px'>" +
					sym + "</td>"
			}
			rc := ""
			if n < len(differing) {
				rc = " style='background:#fdf3e3'"
			}
			w("<tr", rc, "><td>", esc(it), "</td>", cells, "</tr>")
		}
		w("</table>")
	}

	w("<h2>Filters &amp; geo-blocking — side-by-side</h2>" +
		"<small>&#10004; = blocked on that firewall, &#10008; = not " +
		"blocked. Rows that differ are listed first and highlighted.</small>")
	comparisonMatrix("Content filter categories", "Category", catSets)
	comparisonMatrix("Geo-IP blocked countries", "Country", geoSets)

	return reportPage("SonicWall Configuration Comparison",
		"Differences across "+itoa(len(configs))+
			" firewall exports — content filter, IPS, zones, VLANs, "+
			"management", b.String())
}
