package main

// Local web UI for the SonicWall EXP audit tool.
//
//   - Home page: analysis history, newest first, with a search bar and the
//     processed date for each analysis.
//   - "New Analysis" wizard: name the analysis, drag & drop the EXP .zip
//     files (10+ supported), press Process.
//   - Report screen: shows the Remediation summary first, with a left-hand
//     menu for Differences, Compliance, Findings and Remediation tickets.
//
// Everything stays local: uploads, decoded configs, per-analysis SQLite DBs
// and reports live under data/analyses/<id>/.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const host = "127.0.0.1"

var (
	appDBPath    = filepath.Join("data", "app.db")
	analysesDir  = filepath.Join("data", "analyses")
	settingsFile = filepath.Join("data", "settings.json")
)

// Report is one of the audit steps shown in the left-hand menu.
type Report struct{ Key, Label, Desc string }

var reports = []Report{
	{"summary", "Remediation summary",
		"Every fix per firewall at a glance — counts & shared fixes"},
	{"differences", "Differences",
		"What differs between the firewalls, side by side"},
	{"compliance", "Compliance",
		"Pass / fail against every rule (green / red matrix)"},
	{"findings", "Findings",
		"Risky rules, open ports, content filter & geo"},
	{"remediation", "Remediation",
		"Per-firewall fix tickets — tasks, steps & options"},
}

func reportLabel(key string) (string, bool) {
	for _, r := range reports {
		if r.Key == key {
			return r.Label, true
		}
	}
	return "", false
}

// App is the web application: the analysis index plus the lock that
// serialises processing runs and settings changes.
type App struct {
	db *sql.DB
	mu sync.Mutex
}

func newApp() (*App, error) {
	if err := os.MkdirAll(analysesDir, 0o755); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", appDBPath)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS analyses(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        processed_at TEXT,
        num_firewalls INTEGER,
        firewalls TEXT,
        errors TEXT)`); err != nil {
		db.Close()
		return nil, fmt.Errorf("opening %s: %w", appDBPath, err)
	}
	return &App{db: db}, nil
}

// analysis is one row of the history.
type analysis struct {
	ID        int64
	Name      string
	Processed string // "" = never
	NumFw     int64
	Firewalls string
	Errors    string
}

func (a *App) getAnalysis(rid int64) (*analysis, error) {
	var ts, fws, errs sql.NullString
	var nf sql.NullInt64
	row := &analysis{ID: rid}
	err := a.db.QueryRow("SELECT name,processed_at,num_firewalls,firewalls,errors "+
		"FROM analyses WHERE id=?", rid).Scan(&row.Name, &ts, &nf, &fws, &errs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	row.Processed, row.NumFw, row.Firewalls, row.Errors = ts.String, nf.Int64, fws.String, errs.String
	return row, nil
}

func nowStamp() string { return time.Now().Format("2006-01-02 15:04") }

// ---------------------------------------------------------------------------
// Settings / branding
// ---------------------------------------------------------------------------

func loadSettings() map[string]any {
	s := map[string]any{}
	data, err := os.ReadFile(settingsFile)
	if err != nil || json.Unmarshal(data, &s) != nil || s == nil {
		return map[string]any{}
	}
	return s
}

func saveSettings(s map[string]any) error {
	if err := os.MkdirAll(filepath.Dir(settingsFile), 0o755); err != nil {
		return err
	}
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return os.WriteFile(settingsFile, data, 0o644)
}

// Brand is the configured branding, with defaults.
type Brand struct{ Name, URL, Logo string } // Logo: data: URI or ""

func brand() Brand {
	b, _ := loadSettings()["branding"].(map[string]any)
	str := func(key string) string {
		s, _ := b[key].(string)
		return s
	}
	return Brand{
		Name: or(strings.TrimSpace(str("name")), "AuditHat.com"),
		URL:  strings.TrimSpace(str("url")),
		Logo: str("logo"),
	}
}

// applyReportBranding swaps the AUDITHAT.COM wordmark in a stored report's
// header for the configured company name/logo — done at serve time so it
// applies to every report, past and future, without a re-run.
func applyReportBranding(doc string) string {
	b := brand()
	if b.Name == "AuditHat.com" && b.Logo == "" {
		return doc
	}
	rep := strings.ToUpper(esc(b.Name))
	if b.Logo != "" {
		rep = "<img src='" + esc(b.Logo) + "' style='max-height:36px;" +
			"display:block;margin-bottom:8px'>" + rep
	}
	return strings.Replace(doc, "AUDITHAT.COM", rep, 1)
}

// ---------------------------------------------------------------------------
// Shared page chrome
// ---------------------------------------------------------------------------

func page(title, body, headerExtra string) string {
	b := brand()
	logo := ""
	if b.Logo != "" {
		logo = "<img src='" + esc(b.Logo) + "' style='height:28px;" +
			"align-self:center'>"
	}
	spacer := "<span style='flex:1'></span>"
	if has(headerExtra, "flex:1") {
		spacer = ""
	}
	gear := "<a href='/settings' title='Settings' " +
		"style='font-size:17px'>&#9881;</a>"
	return "<!doctype html><meta charset='utf-8'><title>" + esc(title) + "</title>" +
		appCSS + "<header>" + logo + "<h1>" + esc(b.Name) + "</h1>" +
		"<span class='sub'>SonicWall EXP Audit</span>" +
		headerExtra + spacer + gear + "</header>" + body
}

// ---------------------------------------------------------------------------
// Firewall standards / rules
// ---------------------------------------------------------------------------

// rulesJSON is the rules file as written (no built-in defaults), without the
// "_note" keys.
func rulesJSON() *OMap {
	out := newOMap()
	data, err := os.ReadFile(rulesFileName)
	if err != nil {
		return out
	}
	v, err := parseJSON(data)
	m := asMap(v)
	if err != nil || m == nil {
		return out
	}
	for _, k := range m.keys {
		if !strings.HasPrefix(k, "_") {
			out.set(k, m.vals[k])
		}
	}
	return out
}

// category title, icon
var stdCategories = [][2]string{
	{"Firewall Management & Admin Access", "&#128273;"},
	{"Threat Protection — IPS & Content Filtering", "&#128737;"},
	{"Network Segmentation — VLANs & Trusted LAN", "&#129521;"},
	{"VPN & Remote Access", "&#128274;"},
	{"Perimeter & External Exposure", "&#127760;"},
	{"Geo-IP Filtering", "&#127758;"},
}

func standardsPage() string {
	r := rulesJSON()
	sub := func(name string) *OMap {
		v, _ := r.get(name)
		if m := asMap(v); m != nil {
			return m
		}
		return newOMap()
	}
	mgmt, vpn, ssh := sub("management"), sub("vpn"), sub("ssh")
	v := stdVars{
		maxIPs:     textOr(mgmt, "max_source_ips", "2"),
		jb:         textOr(mgmt, "admin_source_object", "Mgmt-Jumpbox"),
		adminZones: strings.Join(listOr(mgmt, "admin_allowed_zones", "LAN"), "/"),
		dc:         textOr(mgmt, "external_mgmt_source", "RT Datacenter"),
		dcLegacy:   strings.Join(listOr(mgmt, "external_mgmt_legacy_names", "GMS Addresses"), " / "),
		sshZones:   strings.Join(listOr(ssh, "allowed_zones", "LAN"), "/"),
		sshMax:     textOr(ssh, "max_source_ips", "2"),
		tz:         textOr(r, "trusted_zone", "LAN"),
		trusted:    strings.Join(listOr(r, "trusted_zones", "LAN", "SSLVPN"), ", "),
		vuz:        strings.Join(listOr(r, "vpn_user_zones", "SSLVPN"), ", "),
		mfa:        strings.Join(listOr(vpn, "accepted_mfa", "DUO", "Entra"), " or "),
	}
	var vlanLines [][2]string
	const vlanRef = "Client VLAN segmentation standard"
	ev, _ := r.get("expected_vlan_roles")
	if legacy := asMap(ev); legacy != nil { // legacy {role: [...]}
		for _, role := range legacy.keys {
			vlanLines = append(vlanLines, [2]string{"<b>" + esc(role) + "</b>", vlanRef})
		}
	}
	for _, item := range asList(ev) {
		e := asMap(item)
		if e == nil {
			continue
		}
		txt := ""
		if vid, _ := e.get("vlan"); vid != nil {
			txt = "VLAN " + pyStr(vid) + " &nbsp;"
		}
		role, _ := e.get("role")
		txt += "<b>" + esc(jsonText(role)) + "</b>"
		if p := strOr(e, "purpose"); p != "" {
			txt += " — " + esc(p)
		}
		if s := strOr(e, "segmentation"); s != "" {
			txt += "<br><small>" + esc(s) + "</small>"
		}
		vlanLines = append(vlanLines, [2]string{txt, vlanRef})
	}

	content := standardsContent(v, vlanLines)
	var b strings.Builder
	b.WriteString("<main>" +
		"<p style='color:#3a4a5a;font-size:14px'>These are the firewall " +
		"configuration standards this audit checks against. Values shown " +
		"(IP limits, zones, the jumpbox object, expected VLANs) come from " +
		"<b>compliance_rules.json</b> — edit that file to change the policy.</p>")
	for _, c := range stdCategories {
		cat, icon := c[0], c[1]
		b.WriteString("<div class='stdcat'><h2>" + icon + " " + esc(cat) + "</h2><ul>")
		for _, it := range content[cat] {
			b.WriteString("<li><div class='req'>" + it[0] + "</div>" +
				"<div class='ref'><b>Standards:</b> " + esc(it[1]) + "</div></li>")
		}
		b.WriteString("</ul></div>")
	}
	b.WriteString("</main>")
	return page("Firewall Standards / Rules", b.String(),
		"<span class='sub'>Firewall standards / rules</span>"+
			"<span style='flex:1'></span><a href='/'>Home</a>")
}

// ---------------------------------------------------------------------------
// Pages
// ---------------------------------------------------------------------------

func (a *App) homePage() (string, error) {
	rows, err := a.db.Query(
		"SELECT id,name,processed_at,num_firewalls,firewalls FROM analyses " +
			"ORDER BY processed_at DESC, id DESC")
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var trs strings.Builder
	n := 0
	for rows.Next() {
		var rid int64
		var name string
		var tsN, fwsN sql.NullString
		var nf sql.NullInt64
		if err := rows.Scan(&rid, &name, &tsN, &nf, &fwsN); err != nil {
			return "", err
		}
		n++
		id, ts, fws := strconv.FormatInt(rid, 10), tsN.String, fwsN.String
		rest := esc(lower(fws + " " + ts))
		search := esc(lower(name)) + " " + rest
		trs.WriteString(
			"<tr data-s=\"" + search + "\" data-rest=\"" + rest + "\">" +
				"<td><a href='/analysis/" + id + "' id='nm" + id + "'>" + esc(name) + "</a></td>" +
				"<td>" + esc(or(ts, "—")) + "</td><td>" + strconv.FormatInt(nf.Int64, 10) + "</td>" +
				"<td class='muted'>" + esc(fws) + "</td>" +
				"<td class='acts'><div class='act'>" +
				"<button class='ico' title='Rename' aria-label='Rename' " +
				"onclick='renA(" + id + ")'>" + icoPencil + "</button>" +
				"<button class='ico del' title='Delete' aria-label='Delete' " +
				"onclick='delA(" + id + ")'>" + icoTrash + "</button>" +
				"</div></td></tr>")
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if n == 0 {
		trs.WriteString("<tr><td colspan='5' class='muted'>No analyses yet — " +
			"click <b>New Analysis</b> to start.</td></tr>")
	}
	cats := ""
	for _, c := range stdCategories {
		cats += "<span>" + c[0] + "</span>"
	}
	return page(brand().Name+" — SonicWall EXP Audit", tplHome(cats, trs.String()),
		"<span class='sub'>Analysis history</span>"), nil
}

func wizardPage() string {
	return page("New Analysis", wizardBody, "<span class='sub'>New analysis</span>")
}

// dateStr: analysis processed_at ('YYYY-MM-DD HH:MM') -> 'Sep-04-2026'.
// Falls back to today when the timestamp is missing/unparseable.
func dateStr(ts string) string {
	dt, err := time.Parse("2006-1-2 15:4", strings.TrimSpace(ts))
	if err != nil {
		dt = time.Now()
	}
	return dt.Format("Jan-02-2006")
}

func settingsPage() string {
	b := brand()
	logoPrev := "<img id='logoImg' style='max-height:60px;" +
		"display:none'>"
	noneNote := "<span id='noLogo' class='muted'>No logo uploaded.</span>"
	if b.Logo != "" {
		logoPrev = "<img id='logoImg' src='" + esc(b.Logo) + "' " +
			"style='max-height:60px;display:block'>"
		noneNote = ""
	}
	return page("Settings", tplSettings(esc(b.Name), esc(b.URL), logoPrev, noneNote),
		"<span class='sub'>Settings</span>")
}

func fwChips(fws string) string {
	chips := ""
	for _, f := range strings.Split(fws, ",") {
		if f = strings.TrimSpace(f); f != "" {
			chips += "<span class='fw'>" + esc(f) + "</span>"
		}
	}
	return chips
}

func (a *App) shellPage(rid int64) (string, bool, error) {
	row, err := a.getAnalysis(rid)
	if err != nil || row == nil {
		return "", false, err
	}
	var skipped []string
	if json.Unmarshal([]byte(or(row.Errors, "[]")), &skipped) != nil {
		skipped = nil
	}
	banner := ""
	if len(skipped) > 0 {
		banner = "<div class='banner'>&#9888; Skipped files: " +
			esc(strings.Join(skipped, "; ")) + "</div>"
	}
	id := strconv.FormatInt(rid, 10)
	summary := "<div class='summary'>" +
		"<span class='nm'>" + esc(row.Name) + "</span>" +
		"<span class='meta'>" + strconv.FormatInt(row.NumFw, 10) + " firewall(s)</span>" +
		fwChips(row.Firewalls) +
		"<span class='meta'>processed " + esc(or(row.Processed, "—")) + "</span>" +
		"<span style='flex:1'></span>" +
		"<button class='btn' id='printr' style='padding:7px 14px;" +
		"font-size:13px'>&#128424; Print report</button>" +
		"<a class='btn' href='/analysis/" + id + "/export.html' download " +
		"style='padding:7px 14px;font-size:13px'>&#11015; Export as " +
		"HTML</a>" +
		"<button class='btn' id='rerun' style='padding:7px 14px;" +
		"font-size:13px'>&#8635; Re-run report</button></div>"

	steps := ""
	for i, r := range reports {
		steps += stepLink(i+1, r, i == 0)
	}
	return page(row.Name+" — reports — "+dateStr(row.Processed),
		tplShell(banner, summary, steps, id, reports[0].Key),
		"<span class='sub'>Audit report</span>"+
			"<span style='flex:1'></span><a href='/'>Home</a>"), true, nil
}

func stepLink(n int, r Report, active bool) string {
	cls := ""
	if active {
		cls = " active"
	}
	return "<a href='#' class='step" + cls + "' data-t='" + r.Key + "'>" +
		"<span class='num'>" + itoa(n) + "</span>" +
		"<span class='txt'><b>" + esc(r.Label) + "</b>" +
		"<small>" + esc(r.Desc) + "</small></span></a>"
}

// ---------------------------------------------------------------------------
// Serving stored reports (branding + print cover) and the HTML export
// ---------------------------------------------------------------------------

// cp1252High maps bytes 0x80-0x9F of Windows-1252 to Unicode.
var cp1252High = [32]rune{
	0x20AC, 0x81, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
	0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x8D, 0x017D, 0x8F,
	0x90, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
	0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x9D, 0x017E, 0x0178}

// readReport loads a stored report. Reports written by the earlier Python
// version on Windows are Windows-1252 with CRLF line ends; both are
// normalised so old analyses still open.
func readReport(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	doc := string(data)
	if !utf8.Valid(data) {
		var b strings.Builder
		b.Grow(len(data) + len(data)/8)
		for _, c := range data {
			switch {
			case c >= 0x80 && c <= 0x9f:
				b.WriteRune(cp1252High[c-0x80])
			default:
				b.WriteRune(rune(c))
			}
		}
		doc = b.String()
	}
	return strings.ReplaceAll(doc, "\r\n", "\n"), nil
}

func reportPath(rid int64, key string) string {
	return filepath.Join(analysesDir, strconv.FormatInt(rid, 10), "reports", key+".html")
}

// withPrintCover injects print CSS plus a print-only title page (analysis
// name, report title, a short summary of the report, processed date) into a
// stored report page as it is served — so printing always reflects the
// latest re-run. Defines pdfSave() for the shell's Print button; the
// remediation report also keeps its visible Save-as-PDF toolbar.
func (a *App) withPrintCover(doc string, rid int64, key string) (string, error) {
	row, err := a.getAnalysis(rid)
	if err != nil || row == nil {
		return doc, err
	}
	ts := or(row.Processed, "—")
	lbl, ok := reportLabel(key)
	if !ok {
		lbl = key
	}
	b := brand()
	jsTitle := pyJSONString(b.Name + " - " + row.Name + " - " + lbl + " - " + dateStr(ts))
	logoImg, urlLine, fwLine, bar := "", "", "", ""
	if b.Logo != "" {
		logoImg = "<img src='" + esc(b.Logo) + "' style='max-height:150px;" +
			"max-width:480px;margin-bottom:26px'>"
	}
	if b.URL != "" {
		urlLine = "<div style='font-size:13px;color:#7a8794;margin-top:6px'>" +
			esc(b.URL) + "</div>"
	}
	if row.Firewalls != "" {
		fwLine = "<div style='font-size:14px;color:#7a8794;margin-bottom:8px'>" +
			"Firewalls: " + esc(row.Firewalls) + "</div>"
	}
	if key == "remediation" {
		bar = pdfBar
	}
	inj := tplPrintCover(bar, logoImg, esc(b.Name), esc(row.Name), esc(lbl),
		reportSummaries[key], fwLine, esc(ts), urlLine, jsTitle)
	return strings.Replace(doc, "</style>", "</style>"+inj, 1), nil
}

// servedReport is a stored report the way the app serves it.
func (a *App) servedReport(rid int64, key string) (string, error) {
	doc, err := readReport(reportPath(rid, key))
	if err != nil {
		return "", err
	}
	return a.withPrintCover(applyReportBranding(doc), rid, key)
}

var unsafeNameRun = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// exportPage is the whole analysis as ONE self-contained HTML file that
// looks exactly like the analysis page: header, summary bar, left 'Audit
// steps' nav and the report pane. Each report is served the same way the app
// serves it (branding + print cover applied) and embedded via
// <iframe srcdoc>, so its own CSS/scripts stay intact. Only the active
// report's frame is shown. Returns (filename, html); ok=false if the
// analysis does not exist.
func (a *App) exportPage(rid int64) (fname, doc string, ok bool, err error) {
	row, err := a.getAnalysis(rid)
	if err != nil || row == nil {
		return "", "", false, err
	}
	b := brand()
	steps, frames := "", ""
	first := true
	for i, r := range reports {
		if _, err := os.Stat(reportPath(rid, r.Key)); err != nil {
			continue
		}
		rep, err := a.servedReport(rid, r.Key)
		if err != nil {
			return "", "", false, err
		}
		active := ""
		if first {
			active = " active"
		}
		steps += stepLink(i+1, r, first)
		frames += "<iframe class='rep" + active + "' data-t='" + r.Key + "' " +
			"title='" + esc(r.Label) + "' " +
			"srcdoc=\"" + esc(rep) + "\"></iframe>"
		first = false
	}
	logo := ""
	if b.Logo != "" {
		logo = "<img src='" + esc(b.Logo) + "' style='height:28px;" +
			"align-self:center'>"
	}
	date := dateStr(row.Processed)
	doc = tplExport(esc(row.Name), date, logo, esc(b.Name), esc(nowStamp()),
		strconv.FormatInt(row.NumFw, 10), fwChips(row.Firewalls),
		esc(or(row.Processed, "—")), steps, frames)
	safe := or(strings.Trim(unsafeNameRun.ReplaceAllString(row.Name, "_"), "_."), "analysis")
	return safe + "-audit-" + date + ".html", doc, true, nil
}

// ---------------------------------------------------------------------------
// API
// ---------------------------------------------------------------------------

type apiResult struct {
	code int
	body string // JSON
}

func apiError(code int, msg string) apiResult {
	return apiResult{code, `{"error": ` + pyJSONString(msg) + `}`}
}

var apiOK = apiResult{200, `{"ok": true}`}

// runEngine processes the EXP files of one analysis and rewrites its
// reports and its history row.
func (a *App) runEngine(rid int64, adir string, paths []string) error {
	e := newEngine(rulesFileName, os.Stdout)
	configs, errs, err := e.processPaths(paths, filepath.Join(adir, "decoded"),
		filepath.Join(adir, "sonicwall.db"))
	if err != nil {
		return err
	}
	if len(configs) == 0 {
		return errors.New("no valid EXP configs — " + joinErrors(errs))
	}
	if err := e.writeReports(configs, filepath.Join(adir, "reports")); err != nil {
		return err
	}
	names := make([]string, len(configs))
	for i, c := range configs {
		names[i] = c.FwName
	}
	skipped := make([]string, len(errs))
	for i, fe := range errs {
		skipped[i] = fe.String()
	}
	_, err = a.db.Exec(
		"UPDATE analyses SET processed_at=?,num_firewalls=?,"+
			"firewalls=?,errors=? WHERE id=?",
		nowStamp(), len(configs), strings.Join(names, ", "), pyJSONList(skipped), rid)
	return err
}

func (a *App) apiAnalyze(body []byte) apiResult {
	var data struct {
		Name  any `json:"name"`
		Files []struct {
			Name any `json:"name"`
			Data any `json:"data"`
		} `json:"files"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return apiError(400, "bad JSON")
	}
	name, _ := data.Name.(string)
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Untitled " + nowStamp()
	}
	if len(data.Files) == 0 {
		return apiError(400, "no files uploaded")
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	res, err := a.db.Exec(
		"INSERT INTO analyses(name,processed_at,num_firewalls,firewalls,"+
			"errors) VALUES(?,?,?,?,?)", name, nil, 0, "", "[]")
	if err != nil {
		return apiError(400, err.Error())
	}
	rid, _ := res.LastInsertId()
	adir := filepath.Join(analysesDir, strconv.FormatInt(rid, 10))
	indir := filepath.Join(adir, "input")

	err = func() error {
		for _, d := range []string{indir, filepath.Join(adir, "reports"), filepath.Join(adir, "decoded")} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				return err
			}
		}
		var paths []string
		for i, f := range data.Files {
			upName, _ := f.Name.(string)
			fn := safeName(baseName(upName))
			if fn == "" {
				fn = "file" + itoa(i) + ".zip"
			}
			b64, ok := f.Data.(string)
			if !ok {
				return errors.New("file " + itoa(i) + " has no data")
			}
			raw, err := b64Decode([]byte(b64))
			if err != nil {
				return err
			}
			p := filepath.Join(indir, fmt.Sprintf("%02d_%s", i, fn))
			if err := os.WriteFile(p, raw, 0o644); err != nil {
				return err
			}
			paths = append(paths, p)
		}
		return a.runEngine(rid, adir, paths)
	}()
	if err != nil {
		os.RemoveAll(adir)
		a.db.Exec("DELETE FROM analyses WHERE id=?", rid)
		return apiError(400, err.Error())
	}
	return apiResult{200, `{"id": ` + strconv.FormatInt(rid, 10) + `}`}
}

func (a *App) apiSettings(body []byte) apiResult {
	var data map[string]any
	if err := json.Unmarshal(body, &data); err != nil || data == nil {
		return apiError(400, "bad JSON")
	}
	logoVal, hasLogo := data["logo"]
	logo, _ := logoVal.(string)
	if logo != "" {
		if !(strings.HasPrefix(logo, "data:image/") && has(runePrefix(logo, 64), ";base64,")) {
			return apiError(400, "logo must be an image file")
		}
		if runeLen(logo) > 3_000_000 {
			return apiError(400, "logo too large (2 MB max)")
		}
	}
	text := func(v any, max int) string {
		s, ok := v.(string)
		if !ok {
			if v == nil {
				s = "None"
			} else {
				s = fmt.Sprint(v)
			}
		}
		return runePrefix(strings.TrimSpace(s), max)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := loadSettings()
	b, _ := s["branding"].(map[string]any)
	if b == nil {
		b = map[string]any{}
		s["branding"] = b
	}
	if v, ok := data["name"]; ok {
		b["name"] = text(v, 80)
	}
	if v, ok := data["url"]; ok {
		b["url"] = text(v, 200)
	}
	if hasLogo && logoVal != nil {
		b["logo"] = logo
	}
	if err := saveSettings(s); err != nil {
		return apiError(500, err.Error())
	}
	return apiOK
}

// apiRerun re-processes an analysis's stored EXP files with the current
// engine and rules, and rewrites its reports in place.
func (a *App) apiRerun(rid int64) apiResult {
	adir := filepath.Join(analysesDir, strconv.FormatInt(rid, 10))
	indir := filepath.Join(adir, "input")
	entries, err := os.ReadDir(indir)
	if err != nil {
		return apiError(404, "analysis not found")
	}
	var paths []string
	for _, ent := range entries {
		if !strings.HasPrefix(ent.Name(), ".") {
			paths = append(paths, filepath.Join(indir, ent.Name()))
		}
	}
	sort.Strings(paths)
	if len(paths) == 0 {
		return apiError(400, "no stored input files for this analysis")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.runEngine(rid, adir, paths); err != nil {
		return apiError(400, err.Error())
	}
	return apiOK
}

func (a *App) apiRename(rid int64, body []byte) apiResult {
	var data map[string]any
	if err := json.Unmarshal(body, &data); err != nil || data == nil {
		return apiError(400, "bad JSON")
	}
	name, _ := data["name"].(string)
	name = runePrefix(strings.TrimSpace(name), 120)
	if name == "" {
		return apiError(400, "Name cannot be empty")
	}
	res, err := a.db.Exec("UPDATE analyses SET name=? WHERE id=?", name, rid)
	if err != nil {
		return apiError(500, err.Error())
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return apiError(404, "Analysis not found")
	}
	return apiResult{200, `{"ok": true, "name": ` + pyJSONString(name) + `}`}
}

func (a *App) apiDelete(rid int64) apiResult {
	a.mu.Lock()
	defer a.mu.Unlock()
	os.RemoveAll(filepath.Join(analysesDir, strconv.FormatInt(rid, 10)))
	if _, err := a.db.Exec("DELETE FROM analyses WHERE id=?", rid); err != nil {
		return apiError(500, err.Error())
	}
	return apiOK
}

// ---------------------------------------------------------------------------
// HTTP server
// ---------------------------------------------------------------------------

var (
	reAnalysis = regexp.MustCompile(`^/analysis/(\d+)$`)
	reExport   = regexp.MustCompile(`^/analysis/(\d+)/export\.html$`)
	reReport   = regexp.MustCompile(`^/analysis/(\d+)/report/([a-z]+)$`)
	reRename   = regexp.MustCompile(`^/api/rename/(\d+)$`)
	reDelete   = regexp.MustCompile(`^/api/delete/(\d+)$`)
	reRerun    = regexp.MustCompile(`^/api/rerun/(\d+)$`)
)

func sendHTML(w http.ResponseWriter, code int, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(code)
	io.WriteString(w, body)
}

func sendJSON(w http.ResponseWriter, res apiResult) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(res.body)))
	w.WriteHeader(res.code)
	io.WriteString(w, res.body)
}

// id reads the numeric capture of a route; ok=false when it is not a
// usable analysis id.
func routeID(re *regexp.Regexp, path string) (int64, []string, bool) {
	m := re.FindStringSubmatch(path)
	if m == nil {
		return 0, nil, false
	}
	rid, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return -1, m, true // matches the route but can never exist
	}
	return rid, m, true
}

func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "AuditHat/1.0")
	path := r.RequestURI
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	switch r.Method {
	case http.MethodGet:
		defer func() {
			if rec := recover(); rec != nil {
				sendHTML(w, 500, "<pre>Server error: "+esc(fmt.Sprint(rec))+"</pre>")
			}
		}()
		if err := a.get(w, path); err != nil {
			sendHTML(w, 500, "<pre>Server error: "+esc(err.Error())+"</pre>")
		}
	case http.MethodPost:
		defer func() {
			if rec := recover(); rec != nil {
				sendJSON(w, apiError(500, fmt.Sprint(rec)))
			}
		}()
		body, err := io.ReadAll(r.Body)
		if err != nil {
			sendJSON(w, apiError(500, err.Error()))
			return
		}
		sendJSON(w, a.post(path, body))
	default:
		w.WriteHeader(http.StatusNotImplemented)
	}
}

func (a *App) get(w http.ResponseWriter, path string) error {
	switch path {
	case "/":
		doc, err := a.homePage()
		if err != nil {
			return err
		}
		sendHTML(w, 200, doc)
		return nil
	case "/new":
		sendHTML(w, 200, wizardPage())
		return nil
	case "/standards":
		sendHTML(w, 200, standardsPage())
		return nil
	case "/settings":
		sendHTML(w, 200, settingsPage())
		return nil
	}
	if rid, _, ok := routeID(reAnalysis, path); ok {
		doc, found, err := a.shellPage(rid)
		if err != nil {
			return err
		}
		if !found {
			sendHTML(w, 404, "<h3>Analysis not found. "+
				"<a href='/'>Home</a></h3>")
			return nil
		}
		sendHTML(w, 200, doc)
		return nil
	}
	if rid, _, ok := routeID(reExport, path); ok {
		fname, doc, found, err := a.exportPage(rid)
		if err != nil {
			return err
		}
		if !found {
			sendHTML(w, 404, "<h3>Analysis not found.</h3>")
			return nil
		}
		w.Header().Set("Content-Disposition", `attachment; filename="`+fname+`"`)
		sendHTML(w, 200, doc)
		return nil
	}
	if rid, m, ok := routeID(reReport, path); ok {
		if _, known := reportLabel(m[2]); known {
			if _, err := os.Stat(reportPath(rid, m[2])); err != nil {
				sendHTML(w, 404, "<h3>Report not found.</h3>")
				return nil
			}
			doc, err := a.servedReport(rid, m[2])
			if err != nil {
				return err
			}
			sendHTML(w, 200, doc)
			return nil
		}
	}
	sendHTML(w, 404, "")
	return nil
}

func (a *App) post(path string, body []byte) apiResult {
	switch path {
	case "/api/analyze":
		return a.apiAnalyze(body)
	case "/api/settings":
		return a.apiSettings(body)
	}
	if rid, _, ok := routeID(reRename, path); ok {
		return a.apiRename(rid, body)
	}
	if rid, _, ok := routeID(reDelete, path); ok {
		return a.apiDelete(rid)
	}
	if rid, _, ok := routeID(reRerun, path); ok {
		return a.apiRerun(rid)
	}
	return apiError(404, "not found")
}
