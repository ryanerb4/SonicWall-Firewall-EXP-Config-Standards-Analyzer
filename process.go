package main

// Parse + store a list of EXP files (the per-analysis pipeline).

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	_ "modernc.org/sqlite"
)

// FileError is a file that could not be parsed.
type FileError struct{ File, Msg string }

func (f FileError) String() string { return f.File + ": " + f.Msg }

func joinErrors(errs []FileError) string {
	parts := make([]string, len(errs))
	for i, e := range errs {
		parts[i] = e.String()
	}
	return strings.Join(parts, "; ")
}

func initDB(db *sql.DB) error {
	_, err := db.Exec(schemaSQL)
	return err
}

func pyBool(b bool) string {
	if b {
		return "True"
	}
	return "False"
}

// store writes one firewall's structured settings to the analysis DB.
func store(db *sql.DB, cfg *Config) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	lic := cfg.Lic
	res, err := tx.Exec(
		"INSERT INTO files(source,fw_name,serial,model,build,ips_global,"+
			"cfs_global,friendly,tenant,sslvpn,gvc) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
		cfg.Source, cfg.FwName, cfg.Serial, cfg.Model,
		cfg.Build, cfg.IPSGlobal, cfg.CFSGlobal, lic.Friendly,
		lic.Tenant, lic.SSLVPN[0]+"/"+lic.SSLVPN[1], lic.GVC[0]+"/"+lic.GVC[1])
	if err != nil {
		return err
	}
	fid, err := res.LastInsertId()
	if err != nil {
		return err
	}
	insert := func(query string, rows [][]any) error {
		if len(rows) == 0 {
			return nil
		}
		stmt, err := tx.Prepare(query)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, row := range rows {
			if _, err := stmt.Exec(row...); err != nil {
				return err
			}
		}
		return nil
	}
	var rows [][]any
	for _, r := range cfg.Rules {
		rows = append(rows, []any{fid, r.Enabled, r.Action, r.SrcZone, r.DstZone,
			r.SrcObj, r.SrcIPList, r.DstObj, r.Service, r.Comment})
	}
	if err := insert("INSERT INTO rules VALUES(?,?,?,?,?,?,?,?,?,?)", rows); err != nil {
		return err
	}
	rows = nil
	for _, code := range lic.Codes {
		s := lic.Services[code]
		rows = append(rows, []any{fid, code, s.Name, s.Status, s.Exp, s.Count, s.Max})
	}
	if err := insert("INSERT INTO licenses VALUES(?,?,?,?,?,?,?)", rows); err != nil {
		return err
	}
	rows = nil
	for _, z := range cfg.Zones {
		rows = append(rows, []any{fid, z.Name, z.ZType, z.CFS, z.IDP, z.GAV, z.ASP, z.Intra})
	}
	if err := insert("INSERT INTO zones VALUES(?,?,?,?,?,?,?,?)", rows); err != nil {
		return err
	}
	rows = nil
	for _, x := range cfg.Interfaces {
		rows = append(rows, []any{fid, x.Name, x.Comment, x.Vlan, x.Parent, x.IP,
			x.Mask, x.HTTPS, x.SSH})
	}
	if err := insert("INSERT INTO interfaces VALUES(?,?,?,?,?,?,?,?,?)", rows); err != nil {
		return err
	}
	rows = nil
	for _, r := range cfg.MgmtRules {
		rows = append(rows, []any{fid, r.Enabled, r.Action, r.SrcZone, r.DstZone,
			r.SrcDesc, r.SrcCount.String(), r.Service})
	}
	if err := insert("INSERT INTO mgmt_rules VALUES(?,?,?,?,?,?,?,?)", rows); err != nil {
		return err
	}
	v := cfg.VPN
	if _, err := tx.Exec(
		"INSERT INTO vpn_auth VALUES(?,?,?,?,?,?,?,?,?,?,?)",
		fid, pyBool(v.SSLVPN), pyBool(v.L2TP), v.AuthMethod,
		v.Directory, strings.Join(v.RadiusServers, ", "),
		strings.Join(v.LDAPServers, ", "), pyBool(v.SAML), pyBool(v.Duo),
		pyBool(v.AdminTOTP), v.MFA); err != nil {
		return err
	}
	return tx.Commit()
}

// fileSafe makes an EXP member name usable as a file name on any OS.
func fileSafe(name string) string {
	var b strings.Builder
	for _, r := range name {
		if r < 0x20 || strings.ContainsRune(`<>:"/\|?*`, r) {
			b.WriteByte('_')
		} else {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "_"
	}
	return b.String()
}

// processPaths parses + stores a list of EXP files. It returns the configs
// (sorted by firewall name) and the files that could not be parsed.
//
// Intermediate data: decodedDir/<name>.txt is a human-readable key=value dump
// of each config; dbPath is a SQLite DB of the parsed, structured settings.
func (e *Engine) processPaths(paths []string, decodedDir, dbPath string) ([]*Config, []FileError, error) {
	if err := os.MkdirAll(decodedDir, 0o755); err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return nil, nil, err
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, nil, err
	}
	defer db.Close()
	if err := initDB(db); err != nil {
		return nil, nil, err
	}
	var configs []*Config
	var errs []FileError
	for _, path := range paths {
		f := filepath.Base(path)
		e.logf("Parsing %s ...\n", f)
		cfg, err := e.parseOne(path, decodedDir)
		if err != nil {
			errs = append(errs, FileError{f, err.Error()})
			e.logf("  SKIPPED %s: %v\n", f, err)
			continue
		}
		if err := store(db, cfg); err != nil {
			return nil, nil, err
		}
		configs = append(configs, cfg)
		e.logf("  %s · %s %s  | %d zones, %d VLANs, %d rules\n",
			cfg.FwName, cfg.Model, cfg.Serial,
			len(cfg.Zones), len(vlansOf(cfg)), len(cfg.Rules))
	}
	sort.SliceStable(configs, func(i, j int) bool {
		return lower(configs[i].FwName) < lower(configs[j].FwName)
	})
	return configs, errs, nil
}

func (e *Engine) parseOne(path, decodedDir string) (*Config, error) {
	flat, err := parseExpFile(path)
	if err != nil {
		return nil, err
	}
	member, err := expMemberName(path)
	if err != nil {
		return nil, err
	}
	var dump strings.Builder
	for i, k := range flat.keys {
		if i > 0 {
			dump.WriteByte('\n')
		}
		dump.WriteString(k + "=" + flat.m[k])
	}
	if err := os.WriteFile(filepath.Join(decodedDir, fileSafe(member)+".txt"),
		[]byte(dump.String()), 0o644); err != nil {
		return nil, err
	}
	return e.extract(flat, member)
}

// writeReports renders every report into dir as <name>.html.
func (e *Engine) writeReports(configs []*Config, dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for name, doc := range e.generateReports(configs) {
		if err := os.WriteFile(filepath.Join(dir, name+".html"), []byte(doc), 0o644); err != nil {
			return fmt.Errorf("writing %s report: %w", name, err)
		}
	}
	return nil
}
