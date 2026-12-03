package main

// Structured extraction from one flat config.

import (
	"fmt"
	"math/big"
	"sort"
	"strings"
)

// SrcCount is how many source IPs a rule admits: Any (unlimited), unknown
// (a named object / group that is not counted) or an exact number.
type SrcCount struct {
	Kind int8 // srcAny, srcUnknown, srcInt
	N    int64
}

const (
	srcAny int8 = iota
	srcUnknown
	srcInt
)

func (c SrcCount) isAny() bool            { return c.Kind == srcAny }
func (c SrcCount) isUnknown() bool        { return c.Kind == srcUnknown }
func (c SrcCount) intOver(n float64) bool { return c.Kind == srcInt && float64(c.N) > n }

func (c SrcCount) String() string {
	switch c.Kind {
	case srcAny:
		return "None"
	case srcUnknown:
		return "?"
	}
	return fmt.Sprint(c.N)
}

// Rule is one access rule. All fields are comparable so two rules can be
// tested for equality the way the Python dicts were.
type Rule struct {
	Enabled   string
	Action    string
	SrcZone   string
	DstZone   string
	SrcObj    string
	SrcDesc   string
	SrcCount  SrcCount
	SrcIPList string
	DstObj    string
	Service   string
	Comment   string
	GeoBlock  bool
}

func (r *Rule) allowOn() bool { return r.Enabled == "1" && r.Action == "Allow" }

func ruleIn(r *Rule, list []*Rule) bool {
	for _, x := range list {
		if *x == *r {
			return true
		}
	}
	return false
}

type Zone struct{ Name, ZType, CFS, IDP, GAV, ASP, Intra string }

type Iface struct {
	Idx                                                     int
	Name, Comment, Vlan, Parent, Zone, IP, Mask, HTTPS, SSH string
}

type AddrObj struct{ Type, IP1, IP2 string }

type SvcObj struct{ Proto, P1, P2 string }

type NatPolicy struct {
	Enabled, Name, SrcIface, DstIface, TransSrc, OrigSrc string
	OrigDst, OrigSvc, TransDst, TransSvc, Comment        string
}

type LicService struct{ Name, Status, Exp, Count, Max string }

type License struct {
	Friendly, Tenant, Registered string
	Codes                        []string // service codes in file order
	Services                     map[string]*LicService
	SSLVPN, GVC                  [2]string // (used, max)
}

type CFSProfile struct {
	Name          string
	Blocked       []string
	Total         int
	ForbiddenURLs string
	AllowedURLs   string
	SafeSearch    string
	HTTPSFilter   string
}

type Geo struct {
	Enforcement, BlockAll, BlockUnknown, Botnet, PolicyBased bool
	BlockedCountries                                         []string
	BlockedCount                                             int
}

type VPNAuth struct {
	SSLVPN, L2TP           bool
	SSLVPNPort, SSLVPNPool string
	AuthMethod             string
	RadiusServers          []string
	Directory              string
	LDAPServers            []string
	SAML                   bool
	SAMLServers            []string
	Duo, AdminTOTP         bool
	MFA                    string
	MFAKinds               []string
	VPNMFA, MFAUnverified  bool
	OTPGroups              []string
	DirectoryState         string
}

type LocalUser struct {
	Name     string
	Builtin  bool
	Comment  string
	Enabled  bool
	Admin    bool
	VPN      *bool // nil = unknown (not recorded in the export)
	MemberOf []string
}

type IPGroup struct {
	Name    string
	IPs     []string
	Members []string
}

// Config is everything the reports need from one firewall export.
type Config struct {
	Source, FwName, Serial, Model, Build string
	IPSGlobal, CFSGlobal                 string
	GMSEnabled                           bool
	GMSAddr                              string
	Lic                                  *License
	CFSProfiles                          []*CFSProfile
	Geo                                  *Geo
	Zones                                []*Zone
	Interfaces                           []*Iface
	Rules                                []*Rule // ALL access rules
	MgmtRules                            []*Rule // subset: management-service rules
	Addr                                 map[string]*AddrObj
	LanSubnet                            string
	Groups                               map[string][]string
	VPN                                  *VPNAuth
	LocalUsers                           []*LocalUser
	Svcs                                 map[string]*SvcObj
	SvcGroups                            map[string][]string
	Nat                                  []*NatPolicy
	IPGroups                             []*IPGroup
}

var actionNames = map[string]string{"0": "Deny", "1": "Discard", "2": "Allow", "3": "Deny"}

// Security-service license codes we care about for the audit (in order).
var licenseCodes = [][2]string{
	{"IDP", "Gateway AV / IPS / App Control"},
	{"CFSP", "Content Filtering Service"},
	{"ADVANCEDDNS", "DNS Filtering"},
	{"SBX", "Capture ATP (sandbox)"},
	{"UTMAS", "Anti-Spam"},
	{"VPNSSL", "SSL VPN"},
	{"VPNC", "Global VPN Client"},
}

// parseLicense reads the manualLicSummaryData JSON blob.
func parseLicense(flat *Flat) *License {
	info := &License{Services: map[string]*LicService{}}
	raw := flat.get("manualLicSummaryData")
	if raw == "" {
		return info
	}
	v, err := parseJSON([]byte(raw))
	top := asMap(v)
	if err != nil || top == nil {
		return info
	}
	dv, _ := top.get("data")
	j := asMap(dv)
	text := func(m *OMap, key string) string {
		x, _ := m.get(key)
		return jsonText(x)
	}
	info.Friendly = text(j, "friendly-name")
	info.Tenant = text(j, "tenant-name")
	info.Registered = text(j, "registered")
	sv, _ := j.get("securityServices")
	for _, item := range asList(sv) {
		s := asMap(item)
		if s == nil {
			continue
		}
		cv, _ := s.get("serviceCode")
		code := pyStr(cv)
		if _, seen := info.Services[code]; !seen {
			info.Codes = append(info.Codes, code)
		}
		info.Services[code] = &LicService{
			Name:   text(s, "securityService"),
			Status: text(s, "status"),
			Exp:    text(s, "expiration"),
			Count:  text(s, "count"),
			Max:    text(s, "maxCount"),
		}
	}
	if ssl := info.Services["VPNSSL"]; ssl != nil {
		info.SSLVPN = [2]string{ssl.Count, ssl.Max}
	}
	if gvc := info.Services["VPNC"]; gvc != nil {
		info.GVC = [2]string{gvc.Count, gvc.Max}
	}
	return info
}

// extract builds the structured config from the flat settings.
func (e *Engine) extract(flat *Flat, sourceName string) (*Config, error) {
	geo, err := parseGeo(flat)
	if err != nil {
		return nil, err
	}
	cfg := &Config{
		Source:      sourceName,
		FwName:      or(flat.get("firewallName"), "(unnamed)"),
		Serial:      flat.get("serialNumber"),
		Model:       flat.get("shortProdName"),
		Build:       flat.get("buildNum"),
		IPSGlobal:   flat.get("isIDPEnabled"),
		CFSGlobal:   flat.get("cfsEnabled"),
		GMSEnabled:  lower(flat.get("gmsServerEnable")) == "on",
		GMSAddr:     flat.get("gmsServerAddr"),
		Lic:         parseLicense(flat),
		CFSProfiles: parseCFSCategories(flat),
		Geo:         geo,
	}

	// Address objects, for resolving rule sources to IP counts
	addr := map[string]*AddrObj{}
	for i, n := 0, flat.count("addrObjId"); i < n; i++ {
		addr[flat.idx("addrObjId", i)] = &AddrObj{
			Type: flat.idx("addrObjType", i),
			IP1:  or(flat.idx("addrObjIp1", i), flat.idx("addrObjIp", i)),
			IP2:  flat.idx("addrObjIp2", i),
		}
	}
	cfg.Addr = addr

	// This branch's LAN (trusted) subnet, as CIDR — used to build the other
	// branches' source object for branch-to-branch VPN rules.
	if lan := addr["LAN Primary Subnet"]; lan != nil && lan.Type == "4" {
		if n, ok := parseIPv4Net(lan.IP1 + "/" + lan.IP2); ok {
			cfg.LanSubnet = n.String()
		}
	}

	// Address GROUPS: addro_atomToGrp_N (member) <-> addro_grpToGrp_N (group)
	groups := map[string][]string{}
	for i, n := 0, flat.count("addro_grpToGrp"); i < n; i++ {
		grp, mem := flat.idx("addro_grpToGrp", i), flat.idx("addro_atomToGrp", i)
		if grp != "" && mem != "" {
			groups[grp] = append(groups[grp], mem)
		}
	}
	cfg.Groups = groups

	// VPN authentication & MFA posture
	cfg.VPN = e.detectVPNAuth(flat)

	// Local user accounts (built-in admin + any userObjId_N entries)
	cfg.LocalUsers = parseLocalUsers(flat)

	// Zones
	for i, n := 0, flat.count("zoneObjId"); i < n; i++ {
		cfg.Zones = append(cfg.Zones, &Zone{
			Name:  flat.idx("zoneObjId", i),
			ZType: flat.idx("zoneObjZoneType", i),
			CFS:   flat.idx("zoneObjCflProfile", i),
			IDP:   flat.idx("zoneObjMyIDPProfile", i),
			GAV:   flat.idx("zoneObjGavProfile", i),
			ASP:   flat.idx("zoneObjASProfile", i),
			Intra: flat.idx("zoneObjIntraZoneCom", i),
		})
	}

	// Interfaces (VLANs are sub-interfaces with a non-zero vlan_tag)
	for i, n := 0, flat.count("iface_name"); i < n; i++ {
		cfg.Interfaces = append(cfg.Interfaces, &Iface{
			Idx:     i,
			Name:    flat.idx("iface_name", i),
			Comment: flat.idx("iface_comment", i),
			Vlan:    flat.idxDef("iface_vlan_tag", i, "0"),
			Parent:  flat.idx("iface_vlan_parent", i),
			Zone:    flat.idx("interface_Zone", i),
			IP:      flat.idx("iface_static_ip", i),
			Mask:    flat.idx("iface_static_mask", i),
			HTTPS:   flat.idx("iface_https_mgmt", i),
			SSH:     flat.idx("iface_ssh_mgmt", i),
		})
	}

	// All access rules
	for i, n := 0, flat.count("policyAction"); i < n; i++ {
		src := flat.idx("policySrcNet", i)
		count, desc, iplist := resolveSource(src, addr)
		act := flat.idx("policyAction", i)
		if name, ok := actionNames[act]; ok {
			act = name
		}
		cfg.Rules = append(cfg.Rules, &Rule{
			Enabled:   flat.idx("policyEnabled", i),
			Action:    act,
			SrcZone:   flat.idx("policySrcZone", i),
			DstZone:   flat.idx("policyDstZone", i),
			SrcObj:    or(src, "Any"),
			SrcDesc:   desc,
			SrcCount:  count,
			SrcIPList: iplist,
			DstObj:    or(flat.idx("policyDstNet", i), "Any"),
			Service:   or(flat.idx("policyDstSvc", i), "Any"),
			Comment:   flat.idx("policyComment", i),
			GeoBlock:  flat.idx("policyGeoIpBlock", i) == "1",
		})
	}
	for _, r := range cfg.Rules {
		if has(r.Service, "Management") {
			cfg.MgmtRules = append(cfg.MgmtRules, r)
		}
	}

	// Service objects & groups — to resolve service names to protocol/ports
	cfg.Svcs = map[string]*SvcObj{}
	for i, n := 0, flat.count("svcObjId"); i < n; i++ {
		if flat.idx("svcObjType", i) == "1" { // 1 = single service
			cfg.Svcs[flat.idx("svcObjId", i)] = &SvcObj{
				Proto: flat.idx("svcObjIpType", i),
				P1:    flat.idx("svcObjPort1", i),
				P2:    flat.idx("svcObjPort2", i),
			}
		}
	}
	cfg.SvcGroups = map[string][]string{}
	for i, n := 0, flat.count("so_atomToGrp"); i < n; i++ {
		mem, grp := flat.idx("so_atomToGrp", i), flat.idx("so_grpToGrp", i)
		if mem != "" && grp != "" {
			cfg.SvcGroups[grp] = append(cfg.SvcGroups[grp], mem)
		}
	}

	// NAT policies — used to show where WAN-inbound rules actually land
	for i, n := 0, flat.count("natPolicyEnabled"); i < n; i++ {
		cfg.Nat = append(cfg.Nat, &NatPolicy{
			Enabled:  flat.idx("natPolicyEnabled", i),
			Name:     flat.idx("natPolicyName", i),
			SrcIface: flat.idx("natPolicySrcIface", i),
			DstIface: flat.idx("natPolicyDstIface", i),
			TransSrc: flat.idx("natPolicyTransSrc", i),
			OrigSrc:  flat.idx("natPolicyOrigSrc", i),
			OrigDst:  flat.idx("natPolicyOrigDst", i),
			OrigSvc:  flat.idx("natPolicyOrigSvc", i),
			TransDst: flat.idx("natPolicyTransDst", i),
			TransSvc: flat.idx("natPolicyTransSvc", i),
			Comment:  flat.idx("natPolicyComment", i),
		})
	}

	// IP groups referenced as a source/destination in access rules, resolved
	referenced := newSet()
	for _, r := range cfg.Rules {
		referenced.add(r.SrcObj)
		referenced.add(r.DstObj)
	}
	for _, name := range referenced.sorted() {
		if members, ok := groups[name]; ok {
			cfg.IPGroups = append(cfg.IPGroups, &IPGroup{
				Name:    name,
				IPs:     resolveIPs(name, addr, groups, nil),
				Members: members,
			})
		}
	}
	return cfg, nil
}

// detectVPNAuth detects VPN/user authentication + MFA posture.
//
// Written to fire POSITIVELY when AD/LDAP, Entra/SAML, RADIUS or DUO are
// configured, and to report 'local only / none' when they're absent.
func (e *Engine) detectVPNAuth(flat *Flat) *VPNAuth {
	// --- RADIUS user-login auth (DUO Auth Proxy typically rides RADIUS) ---
	radiusSel := or(flat.getDef("userRadiusSelect", "0"), "0")
	radiusLogin := !inList(radiusSel, "", "0")
	var radiusServers []string
	for i := 0; i < 8; i++ { // SonicOS 7: radiusSrvrHost_N
		host := flat.idx("radiusSrvrHost", i)
		if host != "" && !inList(host, "0.0.0.0", "0") &&
			truthy(flat.idxDef("radiusSrvrIsEnabled", i, "on")) {
			radiusServers = append(radiusServers, host)
		}
	}
	for _, k := range flat.keys { // other builds / spellings
		v := flat.m[k]
		kl := lower(k)
		if strings.HasPrefix(kl, "snwlradius") || has(kl, "acct") ||
			strings.HasPrefix(kl, "radiussrvrhost") { // wireless / accounting / done
			continue
		}
		if has(kl, "radius") && (has(kl, "serverip") || has(kl, "hostname") ||
			strings.HasSuffix(kl, "host") || strings.HasSuffix(kl, "addr")) {
			if v != "" && !inList(v, "0.0.0.0", "0") {
				radiusServers = append(radiusServers, v)
			}
		}
	}

	// --- LDAP / Active Directory ---
	ldapAD := false
	var ldapServers []string
	for i := 0; i < 64; i++ {
		if flat.idx("zoneObjEnableLDAP", i) == "1" || flat.idx("zoneObjEnableAD", i) == "1" {
			ldapAD = true
		}
		if dom := flat.idx("zoneObjADDomain", i); dom != "" {
			ldapAD = true
			ldapServers = append(ldapServers, dom)
		}
	}
	for _, k := range flat.keys {
		v := flat.m[k]
		kl := lower(k)
		if (strings.HasPrefix(kl, "ldapserver") || has(kl, "ldaphostname") ||
			has(kl, "ldapbasedn")) && v != "" && v != "0" {
			ldapAD = true
			ldapServers = append(ldapServers, v)
		}
	}

	// --- Entra / SAML federation ---
	var samlServers []string
	for _, k := range flat.keys {
		v := flat.m[k]
		if has(lower(k), "saml") && v != "" && !inList(v, "0", "off") {
			vl := lower(v)
			if has(vl, "http") || has(vl, "windows.net") || has(vl, "microsoft") ||
				has(vl, ".com") || has(vl, "entityid") {
				samlServers = append(samlServers, v)
			}
		}
	}
	samlEntra := len(samlServers) > 0

	// --- DUO (by name, in any value: hostname/comment/object) ---
	duo := false
	for _, k := range flat.keys {
		if has(lower(flat.m[k]), "duo") {
			duo = true
			break
		}
	}

	// --- TOTP (admin login MFA) ---
	adminTOTP := truthy(flat.get("adminLoginOtpRequire")) ||
		truthy(flat.get("adminObjTotpBindState")) || truthy(flat.get("adminOtpReq"))

	// --- SonicOS one-time passwords on user groups (built-in VPN MFA) ---
	type otp struct{ group, mode string }
	var otpGroups, vpnOTP []otp
	for i, n := 0, flat.count("userGroupObjId"); i < n; i++ {
		req := or(flat.idxDef("userGroupOtpReq", i, "0"), "0")
		if req == "0" {
			continue
		}
		mode := "OTP mode " + req
		switch req {
		case "1":
			mode = "Email OTP"
		case "2":
			mode = "TOTP"
		}
		otpGroups = append(otpGroups, otp{or(flat.idx("userGroupObjId", i), "group "+itoa(i)), mode})
	}
	// groups that gate remote-access VPN logins
	for _, g := range otpGroups {
		gl := lower(g.group)
		if has(strings.ReplaceAll(gl, " ", ""), "vpn") || inList(gl, "everyone", "trusted users") {
			vpnOTP = append(vpnOTP, g)
		}
	}

	// --- VPN service indicators ---
	sslvpn := !inList(flat.getDef("SslvpnsDnsServer1", "0.0.0.0"), "0.0.0.0", "")
	l2tp := truthy(flat.get("L2TPServerEnabled"))
	poolStart := flat.getDef("SslvpnsPPPStartIp", "0.0.0.0")
	poolEnd := flat.getDef("SslvpnsPPPEndIp", "0.0.0.0")
	sslvpnPool := ""
	if !inList(poolStart, "0.0.0.0", "") {
		sslvpnPool = poolStart + " - " + poolEnd
	}

	// --- derive human summaries ---
	radiusSet := sortedUnique(radiusServers)
	var methods []string
	if radiusLogin {
		switch radiusSel {
		case "1":
			methods = append(methods, "RADIUS")
		case "2":
			methods = append(methods, "RADIUS + Local users")
		default:
			methods = append(methods, "RADIUS (mode "+radiusSel+")")
		}
	} else if len(radiusServers) > 0 {
		methods = append(methods, "RADIUS server configured (not selected for login)")
	}
	if ldapAD {
		methods = append(methods, "LDAP/AD")
	}
	authMethod := "Local users only"
	if len(methods) > 0 {
		authMethod = strings.Join(methods, " + ")
	}

	var directory, directoryState string
	switch {
	case ldapAD:
		directory, directoryState = "Active Directory / LDAP", "ok"
	case samlEntra:
		directory, directoryState = "Entra ID / SAML", "ok"
	case radiusLogin && len(radiusServers) > 0:
		directory = "via RADIUS (" + strings.Join(radiusSet, ", ") + ") " +
			"— backend directory not visible in the export"
		directoryState = "review"
	case radiusLogin:
		directory, directoryState = "via RADIUS (server not found in export)", "review"
	default:
		directory, directoryState = "None — local accounts only", "none"
	}

	// Any MFA counts: DUO, Entra/SAML, SonicOS one-time passwords on the VPN
	// user group(s), or a RADIUS server the policy declares as an MFA proxy.
	mfaRadius := newSet()
	for _, x := range strList(e.section("vpn"), "mfa_radius_servers") {
		mfaRadius.add(strings.TrimSpace(x))
	}
	radiusMFASet := newSet()
	for _, h := range radiusServers {
		if mfaRadius.has(h) {
			radiusMFASet.add(h)
		}
	}
	radiusMFA := radiusMFASet.sorted()
	var mfaParts, mfaKinds []string
	if duo {
		mfaParts = append(mfaParts, "DUO")
		mfaKinds = append(mfaKinds, "DUO")
	}
	if len(radiusMFA) > 0 {
		mfaParts = append(mfaParts, "MFA via RADIUS "+strings.Join(radiusMFA, ", ")+
			" (declared in policy)")
		mfaKinds = append(mfaKinds, "DUO")
	}
	if samlEntra {
		mfaParts = append(mfaParts, "Entra/SAML")
		mfaKinds = append(mfaKinds, "Entra")
	}
	for _, g := range otpGroups {
		mfaParts = append(mfaParts, "SonicOS "+g.mode+" on group '"+g.group+"'")
		for _, x := range vpnOTP {
			if x == g {
				mfaKinds = append(mfaKinds, g.mode)
				break
			}
		}
	}
	if adminTOTP {
		mfaParts = append(mfaParts, "TOTP (admin login)")
	}
	vpnMFA := duo || len(radiusMFA) > 0 || samlEntra || len(vpnOTP) > 0
	mfaUnverified := !vpnMFA && radiusLogin && len(radiusServers) > 0
	mfa := "None"
	if len(mfaParts) > 0 {
		mfa = strings.Join(mfaParts, ", ")
	} else if mfaUnverified {
		mfa = "unverified — login auth is RADIUS to " + strings.Join(radiusSet, ", ") +
			" (a DUO Authentication Proxy or NPS with an MFA extension " +
			"presents as plain RADIUS; confirm with its owner)"
	}

	otpLabels := []string{}
	for _, g := range otpGroups {
		otpLabels = append(otpLabels, g.group+" ("+g.mode+")")
	}
	return &VPNAuth{
		SSLVPN: sslvpn, L2TP: l2tp,
		SSLVPNPort:     flat.get("sslvpnSvcPort"),
		SSLVPNPool:     sslvpnPool,
		AuthMethod:     authMethod,
		RadiusServers:  radiusSet,
		Directory:      directory,
		LDAPServers:    sortedUnique(ldapServers),
		SAML:           samlEntra,
		SAMLServers:    sortedUnique(samlServers),
		Duo:            duo,
		AdminTOTP:      adminTOTP,
		MFA:            mfa,
		MFAKinds:       sortedUnique(mfaKinds),
		VPNMFA:         vpnMFA,
		MFAUnverified:  mfaUnverified,
		OTPGroups:      otpLabels,
		DirectoryState: directoryState,
	}
}

// parseLocalUsers lists the user accounts stored on the firewall itself.
//
// Two sources:
//   - the built-in 'admin' account (its settings live under admin* keys);
//   - locally-created users, stored as userObjId_N arrays mirroring the
//     userGroupObj* schema (absent when the firewall has no local users).
//
// Directory (LDAP/AD/Entra) accounts are NOT in the EXP export.
func parseLocalUsers(flat *Flat) []*LocalUser {
	// user groups: name + privilege mask, so a user's PrivMask bits can be
	// translated back to the group names they represent
	type maskGroup struct {
		mask *big.Int
		name string
	}
	var mask2group []*maskGroup
	parseMask := func(s string) *big.Int {
		if m, ok := pyInt(or(s, "0"), 10); ok {
			return m
		}
		return new(big.Int)
	}
	for i, n := 0, flat.count("userGroupObjId"); i < n; i++ {
		gname := flat.idx("userGroupObjId", i)
		m := parseMask(flat.idx("userGroupObjPrivMask", i))
		if gname == "" || m.Sign() == 0 {
			continue
		}
		found := false
		for _, mg := range mask2group {
			if mg.mask.Cmp(m) == 0 {
				mg.name, found = gname, true
				break
			}
		}
		if !found {
			mask2group = append(mask2group, &maskGroup{m, gname})
		}
	}

	isAdminGroup := func(g string) bool {
		gl := lower(g)
		return has(gl, "admin") && !has(gl, "guest")
	}
	isVPNGroup := func(g string) bool {
		return has(strings.ReplaceAll(strings.ReplaceAll(lower(g), " ", ""), "-", ""), "sslvpn")
	}

	// explicit user -> group membership tables (key names vary by firmware;
	// mirror the addro_atomToGrp/addro_grpToGrp pattern used elsewhere)
	membership := map[string][]string{}
	for _, pair := range [][2]string{{"usero_atomToGrp", "usero_grpToGrp"},
		{"userGroupMemberName", "userGroupMemberGroup"}} {
		for i, n := 0, flat.count(pair[0]); i < n; i++ {
			m, g := flat.idx(pair[0], i), flat.idx(pair[1], i)
			if m != "" && g != "" {
				membership[m] = append(membership[m], g)
			}
		}
	}

	// built-in administrator — always present, cannot be disabled
	users := []*LocalUser{{
		Name:     or(flat.get("adminName"), "admin"),
		Builtin:  true,
		Comment:  "Built-in administrator",
		Enabled:  true,
		Admin:    true,
		VPN:      nil, // not recorded in the export
		MemberOf: []string{"SonicWALL Administrators"},
	}}

	// locally-created users (userObjId_N — not present on every firewall)
	for i, n := 0, flat.count("userObjId"); i < n; i++ {
		name := flat.idx("userObjId", i)
		if name == "" {
			continue
		}
		mask := parseMask(flat.idx("userObjPrivMask", i))
		memberOf := append([]string{}, membership[name]...)
		for _, mg := range mask2group {
			if new(big.Int).And(mask, mg.mask).Cmp(mg.mask) == 0 &&
				!containsStr(memberOf, mg.name) {
				memberOf = append(memberOf, mg.name)
			}
		}
		disabled := truthy(flat.idx("userObjDisabled", i)) ||
			inList(lower(flat.idxDef("userObjEnabled", i, "on")), "off", "0", "no")
		admin, vpn := false, flat.idx("userObjVpnDestNet", i) != ""
		for _, g := range memberOf {
			admin = admin || isAdminGroup(g)
			vpn = vpn || isVPNGroup(g)
		}
		users = append(users, &LocalUser{
			Name:     name,
			Comment:  flat.idx("userObjComment", i),
			Enabled:  !disabled,
			Admin:    admin,
			VPN:      &vpn,
			MemberOf: memberOf,
		})
	}
	return users
}

// parseCFSCategories returns the CFS profiles with their BLOCKED category
// names.
//
// cfsCategoryStr = master JSON id->name map; cfsProfileUrlCategoryOpt_N =
// per-category 0/1 mask for profile N (1 = blocked). Fully reliable.
func parseCFSCategories(flat *Flat) []*CFSProfile {
	id2name := map[string]string{}
	if raw := flat.get("cfsCategoryStr"); raw != "" {
		if v, err := parseJSON([]byte(raw)); err == nil {
			ev, _ := asMap(v).get("entries")
		entries:
			for _, entry := range asList(ev) {
				m := asMap(entry)
				if m == nil {
					break
				}
				for _, k := range m.keys {
					id, ok := pyInt(k, 10)
					if !ok {
						break entries
					}
					id2name[id.String()] = pyStr(m.vals[k])
				}
			}
		}
	}
	profiles := []*CFSProfile{}
	for i, n := 0, flat.count("cfsProfileObjId"); i < n; i++ {
		mask := flat.idx("cfsProfileUrlCategoryOpt", i)
		if mask == "" {
			continue
		}
		flags := strings.Split(mask, ",")
		blocked := []string{}
		for pos, f := range flags {
			if f == "1" {
				name, ok := id2name[itoa(pos+1)]
				if !ok {
					name = "Category " + itoa(pos+1)
				}
				blocked = append(blocked, name)
			}
		}
		profiles = append(profiles, &CFSProfile{
			Name:          flat.idx("cfsProfileObjId", i),
			Blocked:       blocked,
			Total:         len(flags),
			ForbiddenURLs: flat.idx("cfsProfileForbiddenUrlsObj", i),
			AllowedURLs:   flat.idx("cfsProfileAllowedUrlsObj", i),
			SafeSearch:    flat.idx("cfsProfileEnableSafeSearch", i),
			HTTPSFilter:   flat.idx("cfsProfileEnableHttpsFlting", i),
		})
	}
	return profiles
}

// parseGeo reads the Geo-IP filter posture + decoded blocked-country list.
//
// The blocked countries are a bitmap (geoInitBitmap). Each country's bit
// position is the low byte of its countryObjIndex; MSB-first bit order.
// Validated: Anonymous-Proxy/Other-Country bits set (matches block-unknown),
// and the OFAC/high-risk cluster (China, Iran, N.Korea, Russia, Syria, ...)
// lands on set bits.
func parseGeo(flat *Flat) (*Geo, error) {
	bm := flat.get("geoInitBitmap")
	pos2name := map[int]string{}
	for i, n := 0, flat.count("countryObjId"); i < n; i++ {
		if ci := flat.idx("countryObjIndex", i); ci != "" {
			if v, ok := pyInt(ci, 10); ok {
				low := new(big.Int).And(v, big.NewInt(0xff))
				pos2name[int(low.Int64())] = flat.idx("countryObjId", i)
			}
		}
	}
	blocked := []string{}
	if bm != "" {
		v, ok := pyInt(bm, 16)
		if !ok {
			return nil, fmt.Errorf("invalid literal for int() with base 16: %s", pyRepr(bm))
		}
		bits := v.Text(2)
		if pad := runeLen(bm)*4 - len(bits); pad > 0 {
			bits = strings.Repeat("0", pad) + bits
		}
		for p, ch := range bits {
			if ch == '1' {
				name, ok := pos2name[p]
				if !ok {
					name = "(country #" + itoa(p) + ")"
				}
				blocked = append(blocked, name)
			}
		}
	}
	count := len(blocked)
	sort.Strings(blocked)
	return &Geo{
		Enforcement:      flat.get("geoEnforcement") == "1",
		BlockAll:         flat.get("geoEnforceBlockAll") == "1",
		BlockUnknown:     lower(flat.get("blockUnknownGeo")) == "on",
		Botnet:           flat.get("botnetBlock") == "1",
		PolicyBased:      flat.get("geoEnfBasedOnPolicy") == "1",
		BlockedCountries: blocked,
		BlockedCount:     count,
	}, nil
}

// resolveIPs recursively resolves an address object OR group to a flat list
// of IP strings (hosts, ranges, networks).
func resolveIPs(name string, addr map[string]*AddrObj, groups map[string][]string, seen strSet) []string {
	if seen == nil {
		seen = newSet()
	}
	if seen.has(name) {
		return nil
	}
	seen.add(name)
	if members, ok := groups[name]; ok {
		var out []string
		for _, m := range members {
			out = append(out, resolveIPs(m, addr, groups, seen)...)
		}
		return out
	}
	obj := addr[name]
	if obj == nil {
		return nil
	}
	switch obj.Type {
	case "1":
		return []string{obj.IP1}
	case "2":
		return []string{obj.IP1 + " - " + obj.IP2}
	case "4":
		return []string{obj.IP1 + "/" + obj.IP2}
	}
	return nil
}

var protoNames = map[string]string{"1": "ICMP", "2": "IGMP", "6": "TCP", "17": "UDP",
	"41": "IPv6", "47": "GRE", "50": "ESP", "51": "AH"}

// servicePorts resolves a service object or group name to
// ['TCP 443', 'UDP 500', ...]; empty when unresolvable (e.g. 'Any').
func servicePorts(cfg *Config, name string, seen strSet) []string {
	if seen == nil {
		seen = newSet()
	}
	if seen.has(name) {
		return nil
	}
	seen.add(name)
	if members, ok := cfg.SvcGroups[name]; ok {
		var out []string
		for _, m := range members {
			var fresh []string
			for _, p := range servicePorts(cfg, m, seen) {
				if !containsStr(out, p) {
					fresh = append(fresh, p)
				}
			}
			out = append(out, fresh...)
		}
		return out
	}
	s := cfg.Svcs[name]
	if s == nil {
		return nil
	}
	proto, ok := protoNames[s.Proto]
	if !ok {
		proto = "proto " + s.Proto
	}
	if s.P1 == "" || s.P1 == "0" {
		return []string{proto}
	}
	port := s.P1 + "-" + s.P2
	if s.P1 == s.P2 || s.P2 == "" || s.P2 == "0" {
		port = s.P1
	}
	return []string{proto + " " + port}
}

// resolveSource returns (ip count, human description, ip list) for a rule's
// source object.
func resolveSource(src string, addr map[string]*AddrObj) (SrcCount, string, string) {
	unknown := SrcCount{Kind: srcUnknown}
	if src == "" || lower(src) == "any" {
		return SrcCount{Kind: srcAny}, "Any (UNRESTRICTED)", "0.0.0.0/0 (any)"
	}
	obj := addr[src]
	if obj == nil {
		return unknown, src, "(named object — see firewall)"
	}
	switch obj.Type {
	case "1": // host
		return SrcCount{srcInt, 1}, obj.IP1 + " (host)", obj.IP1
	case "2": // range
		a, ok1 := parseIPv4(obj.IP1)
		b, ok2 := parseIPv4(obj.IP2)
		if ok1 && ok2 {
			n := int64(b) - int64(a) + 1
			if n < 0 {
				n = 0
			}
			return SrcCount{srcInt, n}, obj.IP1 + "-" + obj.IP2 + " (range)",
				obj.IP1 + " - " + obj.IP2
		}
	case "4": // network
		if net, ok := parseIPv4Net(obj.IP1 + "/" + obj.IP2); ok {
			return SrcCount{srcInt, net.numAddresses()},
				obj.IP1 + "/" + obj.IP2 + " (network)", net.String()
		}
	case "8": // group
		return unknown, src + " (group)", "(address group — expand on firewall)"
	}
	return unknown, src, "(named object)"
}
