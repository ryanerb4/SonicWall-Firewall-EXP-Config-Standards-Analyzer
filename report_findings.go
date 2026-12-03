package main

// The Findings and Compliance reports.

import (
	"sort"
	"strings"
)

func actionCell(r *Rule) string {
	cls := "muted"
	if r.Action == "Allow" {
		cls = "pass"
	}
	return "<span class='" + cls + "'>" + esc(r.Action) + "</span>"
}

type ruleCol struct {
	header string
	cell   func(*Rule) string // returns HTML
}

func rulesTable(rules []*Rule, cols []ruleCol) string {
	if len(rules) == 0 {
		return "<p class='muted'>None.</p>"
	}
	var b strings.Builder
	b.WriteString("<table><tr>")
	for _, c := range cols {
		b.WriteString("<th>" + esc(c.header) + "</th>")
	}
	b.WriteString("</tr>")
	for _, r := range rules {
		// flag unrestricted sources
		rowcls := ""
		if r.SrcCount.isAny() && r.Action == "Allow" {
			rowcls = " class='diff'"
		}
		b.WriteString("<tr" + rowcls + ">")
		for _, c := range cols {
			b.WriteString("<td>" + c.cell(r) + "</td>")
		}
		b.WriteString("</tr>")
	}
	b.WriteString("</table>")
	return b.String()
}

// geoStatus: Geo-IP blocking that applies to a WAN-inbound rule.
func geoStatus(g *Geo, r *Rule) (string, string) {
	if !g.Enforcement {
		return "red", "not enforced"
	}
	if g.PolicyBased {
		if r.GeoBlock {
			return "green", "blocked (per-rule)"
		}
		return "orange", "not on this rule"
	}
	return "green", itoa(g.BlockedCount) + " countries"
}

func openPortsTable(rules []*Rule, geo *Geo) string {
	if len(rules) == 0 {
		return "<p class='muted'>No open ports in this category.</p>"
	}
	geoH := ""
	if geo != nil {
		geoH = "<th>Geo-IP blocking</th>"
	}
	var b strings.Builder
	b.WriteString("<table><tr><th>Service / port</th><th>Zone path</th>" +
		"<th>Destination</th><th>Allowed source</th><th>Source IP(s)</th>" +
		"<th>IP restriction</th>" + geoH + "</tr>")
	// sort worst-first: red, orange, green
	rank := func(r *Rule) int {
		color, _ := compliance(r)
		return colorRank(color)
	}
	for _, r := range sortRulesStable(rules, func(a, b *Rule) bool { return rank(a) < rank(b) }) {
		color, text := compliance(r)
		geoTD := ""
		if geo != nil {
			gc, gt := geoStatus(geo, r)
			geoTD = "<td><span class='pill " + gc + "'>" + esc(gt) + "</span></td>"
		}
		b.WriteString(
			"<tr class='r-" + color + "'><td>" + esc(r.Service) + "</td>" +
				"<td>" + esc(r.SrcZone) + " &rarr; " + esc(r.DstZone) + "</td>" +
				"<td>" + esc(r.DstObj) + "</td><td>" + esc(r.SrcObj) + "</td>" +
				"<td>" + esc(r.SrcIPList) + "</td>" +
				"<td><span class='pill " + color + "'>" + esc(text) + "</span></td>" +
				geoTD + "</tr>")
	}
	b.WriteString("</table>")
	return b.String()
}

// blockers: which firewalls block each content-filter category / country
// (provenance).
func blockers(configs []*Config) (cats, countries map[string][]string) {
	cats, countries = map[string][]string{}, map[string][]string{}
	for _, c := range configs {
		for _, cat := range firstBlocked(c) {
			cats[cat] = append(cats[cat], c.FwName)
		}
		for _, ctry := range c.Geo.BlockedCountries {
			countries[ctry] = append(countries[ctry], c.FwName)
		}
	}
	return
}

func redOrGreen(n int) string {
	if n > 0 {
		return "red"
	}
	return "green"
}

func countRed(rules []*Rule) int { return len(filterRules(rules, isRed)) }

func (e *Engine) buildFindings(configs []*Config) string {
	var b strings.Builder
	w := func(parts ...string) {
		for _, p := range parts {
			b.WriteString(p)
		}
	}
	tz := e.TrustedZone
	sevOrder := func(sev string) int {
		switch sev {
		case "CRITICAL":
			return 0
		case "HIGH":
			return 1
		case "MEDIUM":
			return 2
		case "LOW":
			return 3
		}
		return 9
	}
	totalFw := len(configs)
	// provenance: which firewalls block each category / country
	catBlockers, countryBlockers := blockers(configs)

	// how many firewalls block an item, as two colored cells
	coverageCell := func(who []string) string {
		n := len(who)
		color := "orange"
		if n == totalFw {
			color = "green"
		}
		return "<td><span class='pill " + color + "'>" + itoa(n) + "/" + itoa(totalFw) + "</span></td>" +
			"<td class='muted' style='font-size:11px'>" + esc(strings.Join(who, ", ")) + "</td>"
	}
	yn := func(x, goodYes bool) string {
		cls := "fail"
		if x == goodYes {
			cls = "pass"
		}
		return "<span class='" + cls + "'>" + yesNoWord(x) + "</span>"
	}
	field := func(get func(*Rule) string) func(*Rule) string {
		return func(r *Rule) string { return esc(get(r)) }
	}

	for _, cfg := range configs {
		checklist, findings, coverage, vlanList := e.analyze(cfg)
		w("<div class='card'><h3>", esc(label(cfg)), " "+
			"<small>(", esc(cfg.Source), ")</small></h3>")

		// checklist (traffic-light pills)
		pillColor := map[string]string{"PASS": "green", "FAIL": "red", "REVIEW": "orange"}
		w("<table><tr><th>Checklist item</th><th>Status</th>" +
			"<th>Evidence</th></tr>")
		for _, c := range checklist {
			w("<tr><td>", esc(c.Item), "</td><td><span class='pill ",
				pillColor[c.Status], "'>", c.Status, "</span></td>"+
					"<td>", esc(c.Evidence), "</td></tr>")
		}
		w("</table>")

		// findings
		w("<h3 style='margin-top:16px;font-size:14px'>Risk findings</h3>")
		if len(findings) == 0 {
			w("<p class='muted'>No risk findings.</p>")
		} else {
			sort.SliceStable(findings, func(i, j int) bool {
				return sevOrder(findings[i].Sev) < sevOrder(findings[j].Sev)
			})
			w("<table><tr><th>Severity</th><th>Finding</th>" +
				"<th>Detail</th></tr>")
			for _, f := range findings {
				w("<tr><td><span class='badge ", f.Sev, "'>", f.Sev,
					"</span></td><td>", esc(f.Title), "</td>"+
						"<td>", esc(f.Detail), "</td></tr>")
			}
			w("</table>")
		}

		// VPN authentication & MFA
		v := cfg.VPN
		w("<h3 style='margin-top:16px;font-size:14px'>VPN "+
			"Authentication &amp; MFA</h3><table>"+
			"<tr><td>SSL VPN configured</td><td>", yn(v.SSLVPN, false),
			"</td></tr>"+
				"<tr><td>Login authentication method</td>"+
				"<td>", esc(v.AuthMethod), "</td></tr>"+
				"<tr><td>Directory (AD / Entra)</td>"+
				"<td>", esc(v.Directory), "</td></tr>"+
				"<tr><td>RADIUS servers</td>"+
				"<td>", esc(or(strings.Join(v.RadiusServers, ", "), "—")), "</td></tr>"+
				"<tr><td>Entra / SAML federation</td><td>", yn(v.SAML, true),
			"</td></tr>"+
				"<tr><td>DUO MFA detected</td><td>", yn(v.Duo, true), "</td></tr>"+
				"<tr><td>Admin login TOTP</td><td>", yn(v.AdminTOTP, true),
			"</td></tr>"+
				"<tr><td><b>MFA in use</b></td><td><b>", esc(v.MFA), "</b>"+
				"</td></tr></table>")

		// VPN user isolation & access — verify: isolated from each other,
		// but able to reach LAN + specific resources
		vuz := e.vpnUserZones()
		zmap := zoneMap(cfg)
		u2uOn := false
		for _, z := range vuz {
			if zmap[z] != nil && zmap[z].Intra == "1" {
				u2uOn = true
			}
		}
		lanToV := e.lanToVPNUsers(cfg)
		access := e.vpnUserAccess(cfg)
		w("<h3 style='margin-top:16px;font-size:14px'>VPN user "+
			"isolation &amp; access (", strings.Join(vuz, "/"), ")</h3><table>"+
			"<tr><td>Isolated from each other (intra-zone comm off)</td>"+
			"<td>", yn(!u2uOn, true), "</td></tr>"+
			"<tr><td>", tz, " cannot initiate to VPN users</td>"+
			"<td>", yn(len(lanToV) == 0, true), "</td></tr></table>")
		w("<p style='margin-top:8px'><b>What VPN users can reach</b> " +
			"<small>(should be LAN + only the specific resources they " +
			"need)</small></p>")
		if len(access) == 0 {
			w("<p class='muted'>No explicit VPN-user access rules " +
				"(remote access may be unused, or relies on defaults)." +
				"</p>")
		} else {
			w("<table><tr><th>To zone</th><th>Destination (resource)</th>" +
				"<th>Service</th><th>From (VPN pool)</th></tr>")
			for _, r := range sortRulesStable(access, func(a, b *Rule) bool {
				if a.DstZone != b.DstZone {
					return a.DstZone < b.DstZone
				}
				return a.DstObj < b.DstObj
			}) {
				scls := ""
				if r.Service == "Any" {
					scls = " class='diff'"
				}
				w("<tr><td>", esc(r.DstZone), "</td>"+
					"<td>", esc(r.DstObj), "</td>"+
					"<td", scls, ">", esc(r.Service), "</td>"+
					"<td>", esc(r.SrcObj), "</td></tr>")
			}
			w("</table><small>Highlighted 'Any' service = VPN users can " +
				"reach that resource on all ports; tighten to the specific " +
				"services if possible.</small>")
		}

		// VPN & security service licenses
		lic := cfg.Lic
		w("<h3 style='margin-top:16px;font-size:14px'>VPN &amp; "+
			"security licenses</h3><table>"+
			"<tr><td>SSL VPN licenses (used / max)</td>"+
			"<td><b>", esc(or(lic.SSLVPN[0], "?")), "</b> / ",
			esc(or(lic.SSLVPN[1], "?")), "</td></tr>"+
				"<tr><td>Global VPN Client licenses (used / max)</td>"+
				"<td><b>", esc(or(lic.GVC[0], "?")), "</b> / ",
			esc(or(lic.GVC[1], "?")), "</td></tr></table>")
		w("<table><tr><th>Security service</th><th>Status</th>" +
			"<th>Expires</th></tr>")
		for _, lc := range licenseCodes {
			code, name := lc[0], lc[1]
			if inList(code, "VPNSSL", "VPNC") {
				continue
			}
			s := lic.Services[code]
			if s == nil {
				continue
			}
			cls := "fail"
			if s.Status == "licensed" {
				cls = "pass"
			}
			w("<tr><td>", esc(name), "</td>"+
				"<td class='", cls, "'>", esc(s.Status), "</td>"+
				"<td>", esc(or(s.Exp, "—")), "</td></tr>")
		}
		w("</table>")

		// Trusted network access control — two sections
		w("<h3 style='margin-top:16px;font-size:14px'>Access INTO "+
			"trusted ", tz, " network "+
			"<small>(who can reach the main internal network)</small>"+
			"</h3>")
		w(rulesTable(e.trustedInbound(cfg), []ruleCol{
			{"From zone", field(func(r *Rule) string { return r.SrcZone })},
			{"Source object", field(func(r *Rule) string { return r.SrcObj })},
			{"Source IP(s)", field(func(r *Rule) string { return r.SrcIPList })},
			{"Destination", field(func(r *Rule) string { return r.DstObj })},
			{"Service / port", field(func(r *Rule) string { return r.Service })},
			{"Action", actionCell},
		}))
		w("<h3 style='margin-top:16px;font-size:14px'>Access FROM "+
			"trusted ", tz, " network "+
			"<small>(what the main internal network can reach)</small>"+
			"</h3>")
		w(rulesTable(e.trustedOutbound(cfg), []ruleCol{
			{"To zone", field(func(r *Rule) string { return r.DstZone })},
			{"Destination", field(func(r *Rule) string { return r.DstObj })},
			{"Service / port", field(func(r *Rule) string { return r.Service })},
			{"Action", actionCell},
		}))

		// ===== OPEN PORTS & IP RESTRICTIONS (core analysis) =====
		ext := externalOpenPorts(cfg)
		intern := internalOpenPorts(cfg)
		extOpen, intOpen := countRed(ext), countRed(intern)
		w("<h3 style='margin-top:20px;font-size:15px;color:#0b2540'>" +
			"&#128273; Open ports &amp; IP restrictions</h3>")
		w("<p><b>EXTERNAL — open from the Internet (WAN inbound)</b> "+
			"<span class='pill ", redOrGreen(extOpen), "'>",
			itoa(extOpen), " open to ANY</span></p>")
		w(openPortsTable(ext, cfg.Geo))
		w("<p style='margin-top:12px'><b>INTERNAL — firewall management "+
			"from LAN-side zones</b> "+
			"<span class='pill ", redOrGreen(intOpen), "'>",
			itoa(intOpen), " open to ANY</span></p>")
		w(openPortsTable(intern, nil))
		w("<p><small>Green = restricted to 1-2 source IPs (compliant); " +
			"orange = restricted but broad, a named group, or cleartext " +
			"HTTP; red = open to any source (non-compliant).</small></p>")

		// ===== PORT FORWARDS (inbound NAT) =====
		pfs := portForwards(cfg)
		pfOpen := 0
		for _, f := range pfs {
			if f.Level == "red" {
				pfOpen++
			}
		}
		w("<h3 style='margin-top:20px;font-size:15px;color:#0b2540'>" +
			"&#8646; Port forwards (inbound NAT)</h3>")
		if len(pfs) == 0 {
			w("<p class='pass'>&#10004; No port forwards — no NAT " +
				"policy publishes an internal host on a public IP.</p>")
		} else {
			w("<p>", itoa(len(pfs)), " port forward(s) "+
				"<span class='pill ", redOrGreen(pfOpen), "'>",
				itoa(pfOpen), " open to ANY</span></p>")
			w(portForwardsTable(pfs))
			w("<p><small>Red = reachable from any Internet source; " +
				"orange = restricted but broad / only by the NAT policy's " +
				"source; green = restricted to 1-2 source IPs; gray = no " +
				"WAN access rule admits it.</small></p>")
		}

		// Content filter — blocked categories
		w("<h3 style='margin-top:16px;font-size:14px'>Content filter — " +
			"blocked categories</h3>")
		if len(cfg.CFSProfiles) == 0 {
			w("<p class='muted'>No CFS profiles found.</p>")
		}
		for _, p := range cfg.CFSProfiles {
			w("<p><b>", esc(p.Name), "</b> — ",
				itoa(len(p.Blocked)), " categories blocked")
			if p.SafeSearch != "" {
				w("; Safe Search ", esc(p.SafeSearch))
			}
			if p.HTTPSFilter != "" {
				w("; HTTPS filtering ", esc(p.HTTPSFilter))
			}
			if p.ForbiddenURLs != "" {
				w("; forbidden-URL list: ", esc(p.ForbiddenURLs))
			}
			w("</p>")
			if len(p.Blocked) > 0 {
				w("<table><tr><th>#</th><th>Blocked category</th>" +
					"<th>Firewalls</th><th>Also blocked on</th></tr>")
				for n, cat := range p.Blocked {
					w("<tr><td>", itoa(n+1), "</td><td>", esc(cat), "</td>",
						coverageCell(catBlockers[cat]),
						"</tr>")
				}
				w("</table><small>Orange in 'Firewalls' = not blocked on " +
					"every firewall (inconsistent).</small>")
			} else {
				w("<p class='fail'>No categories blocked in this " +
					"profile.</p>")
			}
		}

		// Geo-IP blocking — blocked countries
		g := cfg.Geo
		w("<h3 style='margin-top:16px;font-size:14px'>Geo-IP blocking — ",
			itoa(g.BlockedCount), " countries blocked</h3><table>"+
				"<tr><td>Geo-IP enforcement</td><td>", yn(g.Enforcement, true),
			"</td></tr>"+
				"<tr><td>Block unknown / unclassified IPs</td>"+
				"<td>", yn(g.BlockUnknown, true), "</td></tr>"+
				"<tr><td>Botnet filtering</td><td>", yn(g.Botnet, true), "</td></tr>"+
				"</table>")
		if len(g.BlockedCountries) > 0 {
			w("<table><tr><th>#</th><th>Blocked country</th>" +
				"<th>Firewalls</th><th>Also blocked on</th></tr>")
			for n, ctry := range g.BlockedCountries {
				w("<tr><td>", itoa(n+1), "</td><td>", esc(ctry), "</td>",
					coverageCell(countryBlockers[ctry]),
					"</tr>")
			}
			w("</table>" +
				"<p class='muted'><small>Orange in 'Firewalls' = not " +
				"blocked on every firewall (inconsistent). Decoded from " +
				"the Geo-IP bitmap; spot-check against the firewall UI." +
				"</small></p>")
		}

		// VLAN role coverage — the suggested VLAN plan vs this firewall
		w("<h3 style='margin-top:16px;font-size:14px'>Expected VLAN " +
			"role coverage (suggested VLAN plan)</h3>" +
			"<table><tr><th>Suggested VLAN</th><th>Role</th>" +
			"<th>Purpose / devices</th><th>Present?</th>" +
			"<th>Configured VLAN(s) · subnet</th>" +
			"<th>Recommended segmentation &amp; access</th>" +
			"<th>Findings / notes</th></tr>")
		for _, cov := range coverage {
			role, matches := cov.Role, cov.Matches
			info := e.roleInfo(role)
			sidTD := "<span class='muted'>—</span>"
			sid := ""
			if info.Vlan != nil {
				sid = pyStr(info.Vlan)
				sidTD = esc(sid)
			}
			seg := esc(info.Segmentation)
			purpose := esc(info.Purpose)
			if len(matches) > 0 {
				var descs, notes []string
				for _, v := range matches {
					descs = append(descs, esc(vlanDesc(v)))
					if info.Vlan != nil && v.Vlan != sid {
						notes = append(notes, "configured as VLAN "+v.Vlan+" "+
							"(plan suggests "+sid+")")
					}
					if v.Zone == "" {
						notes = append(notes, "VLAN "+v.Vlan+" has no zone assigned")
					}
					if v.Comment == "" {
						notes = append(notes, "VLAN "+v.Vlan+" has no name — matched "+
							"by zone "+or(v.Zone, "?")+"; name it")
					}
					if strings.HasPrefix(subnet(v), "—") {
						notes = append(notes, "VLAN "+v.Vlan+" has no IP (bridged / "+
							"unnumbered)")
					}
				}
				noteTD := "<span class='pass'>present</span>"
				if len(notes) > 0 {
					noteTD = "<span class='review'>" + joinEsc(notes, "; ") + "</span>"
				}
				w("<tr><td>", sidTD, "</td><td><b>", esc(role), "</b></td>"+
					"<td>", purpose, "</td><td class='pass'>YES</td>"+
					"<td>", strings.Join(descs, "<br>"), "</td><td><small>", seg, "</small></td>"+
					"<td>", noteTD, "</td></tr>")
			} else {
				w("<tr><td>", sidTD, "</td><td><b>", esc(role), "</b></td>"+
					"<td>", purpose, "</td><td class='review'>no</td>"+
					"<td class='muted'>—</td><td><small>", seg, "</small></td>"+
					"<td class='muted'>not on this firewall — add if the "+
					"site has these devices</td></tr>")
			}
		}
		w("</table>")

		// Configured VLANs — listed under the expected roles so the two can
		// be compared directly (which VLAN satisfies which role, and which
		// VLANs match no expected role at all).
		w("<h4 style='margin:14px 0 6px;font-size:13px'>Configured " +
			"VLANs on this firewall</h4>")
		if len(vlanList) == 0 {
			w("<p class='muted'>No VLAN sub-interfaces configured.</p>")
		} else {
			w("<table><tr><th>VLAN</th><th>Interface</th>" +
				"<th>Name / comment</th><th>Zone</th><th>Subnet</th>" +
				"<th>Matches expected role</th></tr>")
			sorted := append([]*Iface(nil), vlanList...)
			sort.SliceStable(sorted, func(i, j int) bool {
				return vlanSortKey(sorted[i]) < vlanSortKey(sorted[j])
			})
			for _, v := range sorted {
				var roles []string
				for _, cov := range coverage {
					if ifaceIn(v, cov.Matches) {
						roles = append(roles, cov.Role)
					}
				}
				cname := or(esc(v.Comment), "<span class='muted'>(no name)</span>")
				zone := or(esc(v.Zone), "<span class='muted'>—</span>")
				var roleTD string
				if len(roles) > 0 {
					roleTD = "<td class='pass'>" + esc(strings.Join(roles, ", ")) + "</td>"
				} else if hint := e.suggestedRoleForID(v.Vlan); hint != "" {
					roleTD = "<td class='review'>no expected role — VLAN " +
						esc(v.Vlan) + " is the suggested ID for " +
						"<b>" + esc(hint) + "</b>; name/classify it</td>"
				} else {
					roleTD = "<td class='review'>no expected role — " +
						"name/classify it</td>"
				}
				w("<tr><td>", esc(v.Vlan), "</td>"+
					"<td>", esc(v.Name), "</td><td>", cname, "</td>"+
					"<td>", zone, "</td><td>", esc(subnet(v)), "</td>",
					roleTD, "</tr>")
			}
			w("</table>")
		}
		w("</div>")
	}

	return reportPage("SonicWall Security Findings",
		"Risky / loose rules and audit checklist per firewall",
		b.String())
}

// ---------------------- compliance report ----------------------

var statusColor = map[string]string{"PASS": "green", "FAIL": "red", "WARN": "orange", "NA": "gray"}

// strictestBaseline: union of everything blocked anywhere = the strictest
// baseline.
func strictestBaseline(configs []*Config) (cats, countries strSet) {
	cats, countries = newSet(), newSet()
	for _, c := range configs {
		for _, x := range firstBlocked(c) {
			cats.add(x)
		}
		for _, x := range c.Geo.BlockedCountries {
			countries.add(x)
		}
	}
	return
}

func consistencyTable(configs []*Config, union strSet, getter func(*Config) []string) string {
	type exception struct {
		item    string
		missing []string
	}
	var exceptions []exception
	sets := make([]strSet, len(configs))
	for i, c := range configs {
		sets[i] = newSet(getter(c)...)
	}
	for _, item := range union.sorted() {
		var missing []string
		for i, c := range configs {
			if !sets[i].has(item) {
				missing = append(missing, label(c))
			}
		}
		if len(missing) > 0 {
			exceptions = append(exceptions, exception{item, missing})
		}
	}
	if len(exceptions) == 0 {
		return "<p class='pass'>Consistent across all firewalls.</p>"
	}
	var b strings.Builder
	b.WriteString("<table><tr><th>Blocked item</th><th>MISSING on (non-compliant)</th>" +
		"</tr>")
	for _, x := range exceptions {
		b.WriteString("<tr class='r-red'><td>" + esc(x.item) + "</td>" +
			"<td>" + esc(strings.Join(x.missing, ", ")) + "</td></tr>")
	}
	b.WriteString("</table>")
	return b.String()
}

func (e *Engine) buildCompliance(configs []*Config) string {
	// strictest baseline = union of everything blocked across all firewalls
	unionCats, unionCountries := strictestBaseline(configs)

	evals := make([][]*RuleResult, len(configs))
	for i, c := range configs {
		evals[i] = e.evaluateCompliance(c, unionCats, unionCountries)
	}

	var b strings.Builder
	w := func(parts ...string) {
		for _, p := range parts {
			b.WriteString(p)
		}
	}

	// ---- scorecard ----
	w("<h2>Compliance scorecard</h2><p>")
	for i, c := range configs {
		p, f, wn := 0, 0, 0
		for _, r := range evals[i] {
			switch r.Status {
			case "PASS":
				p++
			case "FAIL":
				f++
			case "WARN":
				wn++
			}
		}
		verdict := "<span class='score red'>NON-COMPLIANT</span>"
		if f == 0 {
			verdict = "<span class='score green'>COMPLIANT</span>"
		}
		w("<span class='score gray'>", esc(label(c)), "</span> ", verdict,
			"<span class='score green'>", itoa(p), " pass</span>"+
				"<span class='score red'>", itoa(f), " fail</span>"+
				"<span class='score orange'>", itoa(wn), " warn</span><br>")
	}
	w("</p>")

	// ---- matrix: rules x firewalls, colored cells ----
	w("<h2>Compliance matrix</h2><table><tr><th>Compliance rule</th>",
		fwHeaders(configs), "</tr>")
	symbol := map[string]string{"PASS": "&#10004;", "FAIL": "&#10008;", "WARN": "!",
		"NA": "&ndash;"}
	per := make([]map[string]*RuleResult, len(evals))
	for i, res := range evals {
		per[i] = map[string]*RuleResult{}
		for _, r := range res {
			per[i][r.Rule] = r
		}
	}
	if len(evals) > 0 {
		for _, first := range evals[0] {
			rn := first.Rule
			w("<tr><td>", esc(rn), "</td>")
			for _, pmap := range per {
				st, title := "NA", ""
				if r := pmap[rn]; r != nil {
					st, title = r.Status, esc(r.Detail)
				}
				w("<td class='cell' title='", title, "'>"+
					"<span class='sym-", statusColor[st], "'>", symbol[st],
					"</span></td>")
			}
			w("</tr>")
		}
	}
	w("</table><small>" +
		"<span class='lg sym-green'>&#10004;</span> pass &nbsp; " +
		"<span class='lg sym-red'>&#10008;</span> fail &nbsp; " +
		"<span class='lg sym-orange'>!</span> warning &nbsp; " +
		"<span class='lg sym-gray'>&ndash;</span> not applicable" +
		" &nbsp;(hover a cell for details)</small>")

	// ---- per-firewall detail with evidence ----
	for i, c := range configs {
		w("<div class='card'><h3>", esc(label(c)), " "+
			"<small>(", esc(c.FwName), ")</small></h3>"+
			"<table><tr><th>Rule</th><th>Result</th><th>Details</th></tr>")
		for _, r := range evals[i] {
			color := statusColor[r.Status]
			rowColor := color
			if color == "gray" {
				rowColor = "green"
			}
			w("<tr class='r-", rowColor, "'>"+
				"<td>", esc(r.Rule), "</td>"+
				"<td><span class='pill ", color, "'>", r.Status, "</span></td>"+
				"<td>", esc(r.Detail), "</td></tr>")
		}
		w("</table>")

		// IP groups used in rules
		w("<h3 style='margin-top:16px;font-size:14px'>IP groups " +
			"referenced in access rules</h3>")
		if len(c.IPGroups) == 0 {
			w("<p class='muted'>No address groups referenced.</p>")
		} else {
			w("<table><tr><th>Group name</th><th>Member IPs</th>" +
				"<th># IPs</th></tr>")
			for _, grp := range c.IPGroups {
				shown := "<span class='muted'>(nested/empty — see firewall)</span>"
				if len(grp.IPs) > 0 {
					shown = strings.Join(grp.IPs, ", ")
				}
				w("<tr><td>", esc(grp.Name), "</td><td>", shown, "</td>"+
					"<td>", itoa(len(grp.IPs)), "</td></tr>")
			}
			w("</table>")
		}
		w("</div>")
	}

	// ---- consistency exceptions (strictest baseline) ----
	w("<h2>Consistency exceptions (strictest firewall is the baseline)" +
		"</h2>")
	w("<h3 style='font-size:14px'>Content-filter categories not blocked " +
		"everywhere</h3>")
	w(consistencyTable(configs, unionCats, firstBlocked))
	w("<h3 style='font-size:14px'>Countries not geo-blocked everywhere" +
		"</h3>")
	w(consistencyTable(configs, unionCountries,
		func(c *Config) []string { return c.Geo.BlockedCountries }))

	return reportPage("SonicWall Compliance Report",
		"Pass / fail against the compliance rules in "+
			e.RulesFile, b.String())
}
