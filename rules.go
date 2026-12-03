package main

// Compliance rules: built-in defaults overlaid with compliance_rules.json.

import (
	"fmt"
	"io"
	"os"
	"strings"
)

const rulesFileName = "compliance_rules.json"

const defaultRulesJSON = `{
  "trusted_zone": "LAN",
  "trusted_zones": ["LAN", "SSLVPN"],
  "vpn_user_zones": ["SSLVPN"],
  "lan_requirements": {"content_filter_required": true, "ips_required": true,
                       "no_inbound_from_other_zones": true},
  "ssh": {"must_be_enabled": true, "allowed_zones": ["LAN"],
          "max_source_ips": 2},
  "management": {"max_source_ips": 2, "unrestricted_access_is_red_flag": true,
                 "admin_source_object": "Mgmt-Jumpbox",
                 "admin_source_description":
                 "the jumpbox that runs the Connect Secure agent"},
  "vpn": {"sslvpn_requires_mfa": true, "accepted_mfa": ["DUO", "Entra"],
          "accepted_directory": ["Active Directory", "LDAP", "Entra"]},
  "external_services": {"wan_inbound_any_source_is_red_flag": true,
                        "expected_open_listeners":
                        ["IKE", "SSL VPN", "SSLVPN", "SonicpointN", "NAT-T"]},
  "consistency": {"geo_blocking_match_strictest": true,
                  "content_filter_match_strictest": true},
  "expected_vlan_roles": {},
  "content_filter_exempt_zones": ["WAN", "VPN", "SSLVPN", "MULTICAST", "MGMT"]
}`

// RoleInfo is the per-role detail of the suggested VLAN plan.
type RoleInfo struct {
	Vlan         any // nil = no suggested VLAN id
	Purpose      string
	Segmentation string
	Exclude      []string
}

// Engine holds the policy one audit run is evaluated against.
type Engine struct {
	Rules       *OMap
	RulesFile   string // name shown in the compliance report subtitle
	TrustedZone string
	// Expected VLAN roles: patterns matched case-insensitively against the
	// VLAN name + comment + zone.
	VlanRoles []string
	VlanPats  map[string][]string
	VlanInfo  map[string]*RoleInfo
	InfoOrder []string
	// Zones that do not need content filtering (infrastructure / edge).
	NonCFS strSet
	Log    io.Writer
}

func (e *Engine) logf(format string, a ...any) {
	if e.Log != nil {
		fmt.Fprintf(e.Log, format, a...)
	}
}

// loadRules returns the defaults overlaid with the rules file, if readable.
func loadRules(path string, log io.Writer) *OMap {
	def, err := parseJSON([]byte(defaultRulesJSON))
	if err != nil {
		panic(err)
	}
	rules := asMap(def)
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		// no rules file: fall back to the policy shipped inside the executable
		data, err, log = shippedRules, nil, nil
	}
	if err != nil {
		if log != nil {
			fmt.Fprintf(log, "WARNING: could not read %s (%v); using defaults\n", path, err)
		}
		return rules
	}
	v, err := parseJSON(data)
	loaded := asMap(v)
	if err == nil && loaded == nil {
		err = fmt.Errorf("top level must be a JSON object")
	}
	if err != nil {
		if log != nil {
			fmt.Fprintf(log, "WARNING: could not read %s (%v); using defaults\n", path, err)
		}
		return rules
	}
	for _, k := range loaded.keys {
		if !strings.HasPrefix(k, "_") {
			rules.set(k, loaded.vals[k])
		}
	}
	if log != nil {
		fmt.Fprintf(log, "Loaded compliance rules from %s\n", path)
	}
	return rules
}

// newEngine loads the rules file and derives the policy settings from it.
func newEngine(rulesPath string, log io.Writer) *Engine {
	e := &Engine{
		Rules:       loadRules(rulesPath, log),
		RulesFile:   rulesFileName,
		TrustedZone: "LAN",
		VlanRoles: []string{"Printers", "Phones", "ATM", "Camera",
			"IOT / HVAC / Postage", "ASI / DCI Core Router", "Fedline Router"},
		VlanPats: map[string][]string{
			"Printers":              {"print"},
			"Phones":                {"phone", "voip", "voice"},
			"ATM":                   {"atm"},
			"Camera":                {"camera", "cctv", "nvr", "dvr", "surveil"},
			"IOT / HVAC / Postage":  {"iot", "hvac", "postage", "pitney", "meter"},
			"ASI / DCI Core Router": {"asi", "dci", "core"},
			"Fedline Router":        {"fedline", "frb", "federal reserve", "fed line"},
		},
		VlanInfo: map[string]*RoleInfo{},
		NonCFS:   newSet("WAN", "VPN", "SSLVPN", "MULTICAST", "MGMT"),
		Log:      log,
	}
	if v, ok := e.Rules.get("trusted_zone"); ok {
		e.TrustedZone = pyStr(v)
	}
	exp, _ := e.Rules.get("expected_vlan_roles")
	if list := asList(exp); len(list) > 0 { // suggested VLAN plan (rich)
		e.VlanRoles, e.VlanPats = nil, map[string][]string{}
		for _, item := range list {
			m := asMap(item)
			rv, _ := m.get("role")
			if m == nil || !pyTruthy(rv) {
				continue
			}
			role := pyStr(rv)
			if _, seen := e.VlanPats[role]; !seen {
				e.VlanRoles = append(e.VlanRoles, role)
				e.InfoOrder = append(e.InfoOrder, role)
			}
			e.VlanPats[role] = strList(m, "match")
			info := &RoleInfo{}
			info.Vlan, _ = m.get("vlan")
			info.Purpose = strOr(m, "purpose")
			info.Segmentation = strOr(m, "segmentation")
			for _, x := range strList(m, "exclude") {
				info.Exclude = append(info.Exclude, lower(x))
			}
			e.VlanInfo[role] = info
		}
	} else if m := asMap(exp); m != nil && len(m.keys) > 0 { // legacy {role: [patterns]}
		e.VlanRoles, e.VlanPats = nil, map[string][]string{}
		for _, role := range m.keys {
			e.VlanRoles = append(e.VlanRoles, role)
			e.VlanPats[role] = strList(m, role)
		}
	}
	if v, ok := e.Rules.get("content_filter_exempt_zones"); ok {
		e.NonCFS = newSet()
		for _, x := range asList(v) {
			e.NonCFS.add(pyStr(x))
		}
	}
	return e
}

// strList reads a list of strings from a rules object ([] when absent).
func strList(m *OMap, key string) []string {
	v, _ := m.get(key)
	out := []string{}
	for _, x := range asList(v) {
		out = append(out, pyStr(x))
	}
	return out
}

// strOr is `m.get(key) or ""`.
func strOr(m *OMap, key string) string {
	v, _ := m.get(key)
	if !pyTruthy(v) {
		return ""
	}
	return pyStr(v)
}

// section is RULES[name] as an object (empty when missing).
func (e *Engine) section(name string) *OMap {
	v, _ := e.Rules.get(name)
	if m := asMap(v); m != nil {
		return m
	}
	return newOMap()
}

// listOr is m.get(key, default) for a list of strings.
func listOr(m *OMap, key string, def ...string) []string {
	if _, ok := m.get(key); !ok {
		return def
	}
	return strList(m, key)
}

// textOr is m.get(key, default) rendered as text.
func textOr(m *OMap, key, def string) string {
	v, ok := m.get(key)
	if !ok {
		return def
	}
	return pyStr(v)
}

// limit is a numeric policy limit such as max_source_ips: its display text
// and its value for comparisons.
type limit struct {
	text string
	n    float64
}

func limitOr(m *OMap, key string, def int) limit {
	v, ok := m.get(key)
	if !ok {
		return limit{itoa(def), float64(def)}
	}
	f, _ := numOf(v)
	return limit{pyStr(v), f}
}

func (e *Engine) roleInfo(role string) *RoleInfo {
	if info := e.VlanInfo[role]; info != nil {
		return info
	}
	return &RoleInfo{}
}

// suggestedRoleForID: role whose suggested VLAN id equals this configured
// id, else "".
func (e *Engine) suggestedRoleForID(vid string) string {
	for _, role := range e.InfoOrder {
		info := e.VlanInfo[role]
		if info.Vlan != nil && pyStr(info.Vlan) == vid {
			return role
		}
	}
	return ""
}

func (e *Engine) vpnUserZones() []string {
	return listOr(e.Rules, "vpn_user_zones", "SSLVPN")
}

func (e *Engine) trustedZones() []string {
	return listOr(e.Rules, "trusted_zones", e.TrustedZone)
}

// dcNames: lower-cased names of the sanctioned external-management source
// object (management.external_mgmt_source, e.g. 'RT Datacenter') plus any
// legacy name it may still carry on a firewall.
func (e *Engine) dcNames() strSet {
	m := e.section("management")
	names := append([]string{strOr(m, "external_mgmt_source")},
		strList(m, "external_mgmt_legacy_names")...)
	out := newSet()
	for _, n := range names {
		if t := strings.TrimSpace(n); t != "" {
			out.add(lower(t))
		}
	}
	return out
}

// isDCRule: the rule's Source is the datacenter management object (under its
// current or a legacy name) — a sanctioned rule to KEEP, not delete.
func (e *Engine) isDCRule(r *Rule) bool {
	return e.dcNames().has(lower(strings.TrimSpace(r.SrcObj)))
}
