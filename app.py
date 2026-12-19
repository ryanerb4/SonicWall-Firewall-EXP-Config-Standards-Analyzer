#!/usr/bin/env python3
"""
app.py — Local web UI for the SonicWall EXP audit tool.

Run:
    python3 app.py
then open the printed URL (default http://127.0.0.1:8765).

What it does:
- Home page: analysis history, newest first, with a search bar and the
  processed date for each analysis.
- "New Analysis" wizard: name the analysis, drag & drop the EXP .zip files
  (10+ supported), press Process.
- Report screen: shows the Remediation summary first, with a left-hand menu
  for Compliance, Findings, and Remediation tickets.

Everything stays local: uploads, decoded configs, per-analysis SQLite DBs and
reports live under data/analyses/<id>/. No dependencies beyond the stdlib.
"""

import argparse
import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import nsm_client
import sonicwall_compare as engine

HOST = "127.0.0.1"
PORTS = range(8765, 8790)
APP_DB = os.path.join("data", "app.db")
ANALYSES_DIR = os.path.join("data", "analyses")
SETTINGS_FILE = os.path.join("data", "settings.json")
# key, label, one-line description (shown as numbered audit steps)
REPORTS = [
    ("summary", "Remediation summary",
     "Every fix per firewall at a glance — counts & shared fixes"),
    ("differences", "Differences",
     "What differs between the firewalls, side by side"),
    ("compliance", "Compliance",
     "Pass / fail against every rule (green / red matrix)"),
    ("findings", "Findings",
     "Risky rules, open ports, content filter & geo"),
    ("remediation", "Remediation",
     "Per-firewall fix tickets — tasks, steps & options"),
]
REPORT_KEYS = {r[0] for r in REPORTS}
_LOCK = threading.Lock()
esc = html.escape


# ---------------------------------------------------------------------------
# DB
# ---------------------------------------------------------------------------
def db():
    conn = sqlite3.connect(APP_DB)
    conn.execute("""CREATE TABLE IF NOT EXISTS analyses(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        processed_at TEXT,
        num_firewalls INTEGER,
        firewalls TEXT,
        errors TEXT)""")
    cols = {r[1] for r in conn.execute("PRAGMA table_info(analyses)")}
    if "company_id" not in cols:
        conn.execute("ALTER TABLE analyses ADD COLUMN company_id INTEGER")
    if "metrics" not in cols:
        conn.execute("ALTER TABLE analyses ADD COLUMN metrics TEXT")
    conn.execute("""CREATE TABLE IF NOT EXISTS companies(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        nsm_url TEXT,
        nsm_user TEXT,
        firewalls TEXT NOT NULL DEFAULT '[]',
        created_at TEXT,
        last_run_at TEXT,
        last_status TEXT)""")
    ccols = {r[1] for r in conn.execute("PRAGMA table_info(companies)")}
    if "nsm_group" not in ccols:
        conn.execute("ALTER TABLE companies ADD COLUMN nsm_group TEXT")
    return conn


# ---------------------------------------------------------------------------
# Settings / branding
# ---------------------------------------------------------------------------
def load_settings():
    try:
        with open(SETTINGS_FILE) as fh:
            return json.load(fh)
    except Exception:
        return {}


def save_settings(s):
    os.makedirs(os.path.dirname(SETTINGS_FILE), exist_ok=True)
    with open(SETTINGS_FILE, "w") as fh:
        json.dump(s, fh)


def brand():
    """Branding with defaults: {name, url, logo (data: URI or '')}."""
    b = load_settings().get("branding", {})
    return {"name": (b.get("name") or "").strip() or "AuditHat.com",
            "url": (b.get("url") or "").strip(),
            "logo": b.get("logo") or ""}


def apply_report_branding(doc):
    """Swap the AUDITHAT.COM wordmark in a stored report's header for the
    configured company name/logo — done at serve time so it applies to
    every report, past and future, without a re-run."""
    b = brand()
    if b["name"] == "AuditHat.com" and not b["logo"]:
        return doc
    rep = esc(b["name"]).upper()
    if b["logo"]:
        rep = (f"<img src='{esc(b['logo'])}' style='max-height:36px;"
               f"display:block;margin-bottom:8px'>" + rep)
    return doc.replace("AUDITHAT.COM", rep, 1)


# ---------------------------------------------------------------------------
# Shared page chrome
# ---------------------------------------------------------------------------
APP_CSS = """
<style>
*{box-sizing:border-box}
body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
     margin:0;background:#f6f7f9;color:#1c2530}
header{background:#0b2540;color:#fff;padding:18px 28px;display:flex;
       align-items:baseline;gap:14px}
header h1{margin:0;font-size:19px}
header a{color:#9fc3ec;text-decoration:none;font-size:13px}
header .sub{opacity:.75;font-size:13px}
header .who{font-size:12.5px;color:#c9dbef;margin-right:14px}
div.topnav{display:flex;gap:4px;align-items:baseline;margin-left:10px}
div.topnav a{color:#c9dbef;font-size:14px;padding:4px 10px;border-radius:6px}
div.topnav a:hover{background:rgba(255,255,255,.08);color:#fff}
div.topnav a.on{background:rgba(255,255,255,.14);color:#fff}
div.topnav a.adhoc{font-size:11.5px;padding:2px 8px;margin-left:8px;
  border:1px solid rgba(201,219,239,.45);color:#9fc3ec}
main.wide{max-width:1180px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));
  gap:12px;margin-bottom:16px}
.tile{background:#fff;border-radius:8px;padding:14px 16px;
  box-shadow:0 1px 2px rgba(0,0,0,.06)}
.tile .tl{font-size:12.5px;color:#666;font-weight:600}
.tile .tv{font-size:30px;font-weight:700;margin:4px 0 2px;color:#191919}
.tile .tv small{font-size:14px;color:#666;font-weight:400}
.tile .ts{font-size:12px;color:#666}
.chartwrap{position:relative}
svg.chart{width:100%;height:auto;display:block}
svg.chart .grid{stroke:#e6e9ee;stroke-width:1}
svg.chart .ax{fill:#666;font-size:11px}
svg.chart .ln{fill:none;stroke:#257de0;stroke-width:2;
  stroke-linejoin:round;stroke-linecap:round}
svg.chart .dot{fill:#257de0;stroke:#fff;stroke-width:2}
svg.chart .dl{fill:#191919;font-size:12px;font-weight:700}
svg.chart .xh{stroke:#9aa3ad;stroke-width:1;stroke-dasharray:3 3}
svg.chart .hit{fill:transparent;cursor:crosshair}
.tip{position:absolute;background:#fff;border:1px solid #d5dbe2;
  border-radius:6px;padding:7px 10px;font-size:12px;line-height:1.5;
  box-shadow:0 2px 8px rgba(0,0,0,.12);pointer-events:none;white-space:nowrap}
details.tview{margin-top:8px;font-size:13px}
details.tview summary{cursor:pointer;color:#666}
.sv{display:inline-block;width:9px;height:9px;border-radius:50%;
  margin-right:6px}
.modal{position:fixed;inset:0;background:rgba(11,37,64,.45);z-index:50;
  display:flex;align-items:center;justify-content:center;padding:20px}
.mbox{background:#fff;border-radius:10px;max-width:560px;width:100%;
  padding:22px 24px;box-shadow:0 10px 40px rgba(0,0,0,.25);
  max-height:90vh;overflow:auto}
.mbox h3{margin:0 0 10px;font-size:17px}
.mbox p{font-size:14px;line-height:1.5}
.mbox label{display:block;font-size:13px;font-weight:600}
.mbox label.chk{font-weight:400;background:#fff8e6;border:1px solid #f5d48a;
  border-radius:6px;padding:9px 11px;line-height:1.45}
.mbox #frconf{width:100%;padding:9px 11px;border:1px solid #cdd5dd;
  border-radius:6px;font-size:15px;font-family:ui-monospace,Menlo,monospace;
  margin-top:6px;letter-spacing:.5px}
.btn.danger{background:#c0392b}
.btn.danger:disabled,.btn:disabled{opacity:.45;cursor:not-allowed}
.pbar{height:8px;background:#eef1f4;border-radius:4px;overflow:hidden}
.pbar i{display:block;height:100%;width:0;background:#257de0;
  transition:width .4s}
.lp{min-width:130px}.lp .pbar{height:6px;margin:2px 0 3px}
.lp small{color:#444;white-space:nowrap}
.banner{background:#fdecea;border:1px solid #f3b8b2;border-radius:8px;
  padding:10px 14px;margin:0 0 14px;font-size:14px}
.lp .run{color:#1b64be;font-size:12px}
tr.live td{background:#eef5fd !important}
.frlist{max-height:300px;overflow:auto;font-size:13px;border:1px solid #e6e9ee;
  border-radius:6px;padding:6px 10px}
.frlist .fr{padding:3px 0}
.frlist .fr.done span{color:#0a7f3f}.frlist .fr.failed span{color:#c0392b}
.frlist .fr.waiting{color:#888}
.sbar{display:inline-block;width:60px;height:6px;background:#eef1f4;
  border-radius:3px;margin-right:8px;vertical-align:middle;overflow:hidden}
.sbar i{display:block;height:100%;background:#257de0;border-radius:3px}
main{max-width:1000px;margin:0 auto;padding:26px 28px 60px}
table{border-collapse:collapse;width:100%;background:#fff;font-size:13px;
      box-shadow:0 1px 2px rgba(0,0,0,.06)}
th,td{border:1px solid #e2e6ea;padding:9px 12px;text-align:left}
th{background:#eef1f4;font-weight:600}
tr:nth-child(even) td{background:#fafbfc}
a{color:#0b5cad}
.btn{display:inline-block;background:#0b2540;color:#fff;border:0;
     padding:10px 18px;border-radius:6px;cursor:pointer;font-size:14px;
     text-decoration:none;white-space:nowrap}
.btn:hover{background:#123a63}
.btn[disabled]{opacity:.5;cursor:default}
.bar{display:flex;gap:12px;margin-bottom:18px;align-items:center}
.bar input{flex:1;padding:10px 12px;border:1px solid #cdd5dd;border-radius:6px;
           font-size:14px}
.act{display:flex;gap:4px;justify-content:flex-end;white-space:nowrap}
td.acts{width:1%}
.ico{background:none;border:0;padding:5px;border-radius:5px;cursor:pointer;
     color:#5a6b7c;display:inline-flex;align-items:center;line-height:0}
.ico svg{width:16px;height:16px;fill:none;stroke:currentColor;stroke-width:2;
         stroke-linecap:round;stroke-linejoin:round}
.ico:hover{background:#e8eef5;color:#0b5cad}
.ico.del:hover{background:#fdeeec;color:#c0392b}
.ico[disabled]{opacity:.4;cursor:default}
.ren{display:flex;gap:4px;align-items:center}
#hist th:first-child{width:30%}
.ren input[type=text]{flex:1;width:100%;min-width:0;padding:5px 8px;
                      font-size:13px;border-radius:5px}
.ren .err{color:#c0392b;font-size:12px;margin-left:4px}
.muted{color:#7a8794}
#drop{border:2px dashed #9db2c6;border-radius:10px;padding:46px 20px;
      text-align:center;color:#5a6b7c;background:#fff;cursor:pointer;
      margin:14px 0;font-size:15px}
#drop.hov{border-color:#0b5cad;background:#eef5fc;color:#0b5cad}
#list{list-style:none;padding:0;margin:0 0 14px}
#list li{background:#fff;border:1px solid #e2e6ea;border-radius:6px;
         padding:8px 12px;margin-bottom:6px;display:flex;
         justify-content:space-between;align-items:center;font-size:13px}
#list button{background:none;border:0;color:#c0392b;cursor:pointer}
label{display:block;margin:14px 0 6px;font-weight:600;font-size:14px}
input[type=text]{width:100%;padding:10px 12px;border:1px solid #cdd5dd;
                 border-radius:6px;font-size:14px}
#status{margin-top:14px;font-size:14px;color:#b8860b;min-height:20px}
.summary{background:#fff;border-bottom:1px solid #e2e6ea;padding:12px 22px;
         display:flex;flex-wrap:wrap;gap:10px 26px;align-items:center;
         font-size:13px;color:#3a4a5a}
.summary .nm{font-weight:700;color:#0b2540;font-size:15px}
.summary .fw{background:#eef1f4;border-radius:20px;padding:3px 12px;
             font-weight:600;color:#123a63}
.summary .meta{color:#7a8794}
.layout{display:flex;height:calc(100vh - 108px)}
nav{width:270px;background:#0e2a49;padding:16px 12px;flex-shrink:0;
    overflow-y:auto}
nav .navhead{color:#7fa8d4;font-size:11px;text-transform:uppercase;
             letter-spacing:.08em;font-weight:700;margin:4px 10px 12px}
.step{display:flex;gap:12px;align-items:flex-start;color:#cfe0f2;
      text-decoration:none;padding:12px 12px;border-radius:8px;margin-bottom:6px;
      transition:background .12s}
.step:hover{background:#173d63}
.step.active{background:#1f4d7a;box-shadow:inset 3px 0 0 #6db3f2}
.step .num{flex-shrink:0;width:26px;height:26px;border-radius:50%;
           background:#274e75;color:#cfe0f2;font-weight:700;font-size:13px;
           display:flex;align-items:center;justify-content:center}
.step.active .num{background:#6db3f2;color:#0b2540}
.step .txt b{display:block;color:#fff;font-size:14px;margin-bottom:2px}
.step .txt small{color:#9fbad8;font-size:11.5px;line-height:1.35;display:block}
nav .home{display:block;color:#9fbad8;text-decoration:none;font-size:13px;
          padding:10px 12px;margin-top:8px;border-top:1px solid #274e75}
nav .home:hover{color:#fff}
iframe{flex:1;border:0;background:#f6f7f9}
.banner{background:#fdf3e3;border:1px solid #d98324;color:#8a5a10;
        padding:10px 16px;font-size:13px}
.homecard{display:block;background:#0b2540;color:#fff;border-radius:10px;
          padding:18px 22px;text-decoration:none;margin-bottom:22px}
.homecard:hover{background:#123a63}
.homecard b{font-size:17px;display:block}
.homecard small{opacity:.8;font-size:13px}
.homecard .tags{margin-top:10px}
.homecard .tags span{display:inline-block;background:#1f4d7a;border-radius:20px;
                     padding:3px 11px;font-size:12px;margin:3px 4px 0 0}
.modes{display:grid;grid-template-columns:1fr 1fr;gap:18px;margin-bottom:22px}
.modecard{display:block;background:#fff;border:1px solid #dfe5ec;
          border-radius:12px;padding:22px 24px;text-decoration:none;
          color:#1c2530;box-shadow:0 1px 3px rgba(0,0,0,.06);
          transition:border-color .12s,box-shadow .12s}
.modecard:hover{border-color:#0b5cad;box-shadow:0 3px 10px rgba(11,92,173,.15)}
.modecard .ic{font-size:28px;margin-bottom:8px}
.modecard b{display:block;font-size:18px;color:#0b2540;margin-bottom:6px}
.modecard small{display:block;color:#5a6b7c;font-size:13.5px;line-height:1.5}
.modecard .cnt{display:inline-block;margin-top:12px;background:#eef1f4;
               border-radius:20px;padding:3px 12px;font-size:12px;
               font-weight:600;color:#123a63}
.panel{background:#fff;border:1px solid #e2e6ea;border-radius:10px;
       padding:18px 20px;margin-bottom:18px}
.panel h3{margin:0 0 12px;font-size:15px;color:#0b2540}
.grid3{display:grid;grid-template-columns:1fr 1fr 150px;gap:10px}
.grid3 input{width:100%;padding:9px 11px;border:1px solid #cdd5dd;
             border-radius:6px;font-size:14px;box-sizing:border-box}
.btn.sec{background:#fff;color:#0b2540;border:1px solid #9db2c6}
.btn.sec:hover{background:#eef5fc}
#runlog{background:#0e1c2b;color:#cfe0f2;font:12px/1.55 SFMono-Regular,Menlo,
        Consolas,monospace;padding:12px 14px;border-radius:8px;
        max-height:260px;overflow:auto;white-space:pre-wrap;display:none}
.fwpick td:first-child{width:1%}
.err{color:#c0392b}.ok{color:#0a7f3f}
.btn.small{padding:5px 11px;font-size:12px;margin:0 4px 4px 0}
.stdcat{background:#fff;border:1px solid #e2e6ea;border-radius:10px;
        margin:18px 0;overflow:hidden;box-shadow:0 1px 2px rgba(0,0,0,.05)}
.stdcat h2{margin:0;padding:14px 20px;background:#0b2540;color:#fff;
           font-size:16px;display:flex;gap:10px;align-items:center}
.stdcat ul{list-style:none;margin:0;padding:4px 0}
.stdcat li{padding:13px 20px;border-top:1px solid #eef1f4}
.stdcat li:first-child{border-top:0}
.stdcat .req{font-size:14px;color:#20303f;line-height:1.55}
.stdcat .req b{color:#0b2540}
.stdcat .ref{font-size:11.5px;color:#8a97a4;margin-top:5px}
.stdcat .ref b{color:#5a6b7c}
</style>
"""


def page(title, body, header_extra=""):
    b = brand()
    logo = (f"<img src='{esc(b['logo'])}' style='height:28px;"
            f"align-self:center'>" if b["logo"] else "")
    spacer = "" if "flex:1" in header_extra else "<span style='flex:1'></span>"
    gear = ("<a href='/settings' title='Settings' "
            "style='font-size:17px'>&#9881;</a>")
    who = getattr(CURRENT, "user", None)
    if who:
        gear = (f"<span class='who'>{esc(who)} · <a href='#' onclick=\""
                "fetch('/logout',{method:'POST'}).then(function(){"
                "location='/login'});return false\">sign out</a></span>"
                + gear)
    nav = ("<div class='topnav'><a href='/' data-p='/'>Dashboard</a>"
           "<a href='/companies' data-p='/compan'>Companies</a>"
           "<a href='/standards' data-p='/standards'>Standards</a>"
           "<a href='/adhoc' class='adhoc' data-p='/adhoc' "
           "title='Upload EXP files by hand'>&#8679; Ad-hoc</a></div>"
           "<script>(function(){var p=location.pathname;"
           "document.querySelectorAll('div.topnav a').forEach(function(a){"
           "var k=a.dataset.p;if(k==='/'?p==='/':p.indexOf(k)===0)"
           "a.classList.add('on');});})();</script>")
    return (f"<!doctype html><meta charset='utf-8'><title>{esc(title)}</title>"
            f"{APP_CSS}<header>{logo}<h1>{esc(b['name'])}</h1>{nav}"
            f"{header_extra}{spacer}{gear}</header>{body}")


# ---------------------------------------------------------------------------
# Firewall standards / rules
# ---------------------------------------------------------------------------
def _rules_json():
    try:
        with open("compliance_rules.json") as fh:
            return {k: v for k, v in json.load(fh).items()
                    if not k.startswith("_")}
    except Exception:
        return {}


STD_CATEGORIES = [
    ("Firewall Management & Admin Access", "&#128273;"),
    ("Threat Protection — IPS & Content Filtering", "&#128737;"),
    ("Network Segmentation — VLANs & Trusted LAN", "&#129521;"),
    ("VPN & Remote Access", "&#128274;"),
    ("Perimeter & External Exposure", "&#127760;"),
    ("Geo-IP Filtering", "&#127758;"),
]


def _standards_content():
    r = _rules_json()
    mgmt = r.get("management", {})
    vpn = r.get("vpn", {})
    max_ips = mgmt.get("max_source_ips", 2)
    jb = mgmt.get("admin_source_object", "Mgmt-Jumpbox")
    admin_zones = "/".join(mgmt.get("admin_allowed_zones", ["LAN"]))
    dc = mgmt.get("external_mgmt_source", "RT Datacenter")
    dc_legacy = " / ".join(mgmt.get("external_mgmt_legacy_names",
                                    ["GMS Addresses"]))
    ssh = r.get("ssh", {})
    ssh_zones = "/".join(ssh.get("allowed_zones", ["LAN"]))
    ssh_max = ssh.get("max_source_ips", 2)
    tz = r.get("trusted_zone", "LAN")
    trusted = ", ".join(r.get("trusted_zones", ["LAN", "SSLVPN"]))
    vuz = ", ".join(r.get("vpn_user_zones", ["SSLVPN"]))
    mfa = " or ".join(vpn.get("accepted_mfa", ["DUO", "Entra"]))
    vlans = r.get("expected_vlan_roles") or []
    if isinstance(vlans, dict):                      # legacy {role: [...]}
        vlans = [{"role": k} for k in vlans]
    vlan_lines = []
    for e in vlans:
        vid = f"VLAN {e['vlan']} &nbsp;" if e.get("vlan") is not None else ""
        txt = f"{vid}<b>{esc(e['role'])}</b>"
        if e.get("purpose"):
            txt += f" — {esc(e['purpose'])}"
        if e.get("segmentation"):
            txt += f"<br><small>{esc(e['segmentation'])}</small>"
        vlan_lines.append((txt, "Client VLAN segmentation standard"))

    N53 = "NIST SP 800-53"
    # (category-title, [ (requirement_html, standard_ref), ... ])
    return {
        "Firewall Management & Admin Access": [
            (f"The admin interface (HTTPS/HTTP/SNMP) <b>and</b> SSH may only be "
             f"reached from the <b>{admin_zones}</b> zone. VPN, WAN, and all "
             "other VLANs must be denied management access.",
             f"{N53} AC-6, SC-7; CIS Control 12.6; PCI DSS 1.3, 2.2.7; FFIEC"),
            (f"SSH must be <b>enabled</b>, reachable only from <b>{ssh_zones}</b>"
             f", and restricted to at most <b>{ssh_max}</b> admin IP(s).",
             f"{N53} AC-6; CIS Control 12; PCI DSS 1.3, 2.2.7"),
            (f"Admin/SSH source must be the jumpbox object <b>{jb}</b> (the host "
             f"running the Connect Secure agent) — max <b>{max_ips}</b> IPs. "
             "Unrestricted (Any-source) management access is a red flag.",
             f"{N53} AC-6, SC-7; CIS Control 12; PCI DSS 1.3"),
            ("Cleartext <b>HTTP</b> management must be disabled — HTTPS only.",
             f"{N53} SC-8; PCI DSS 2.2.7; CIS Control 4"),
            (f"<b>NSM management</b> must be implemented — the GMS/NSM "
             f"management channel enabled and firewall management allowed "
             f"from the <b>{esc(dc)}</b> (NSM) addresses. The fleet is managed "
             "centrally by NSM.",
             f"{N53} CM-6, CM-7; CIS Control 4; client NSM standard"),
            (f"Management from outside the LAN is permitted only from the "
             f"<b>{esc(dc)}</b> address object. Those rules are <b>kept</b>; "
             f"a legacy <b>{esc(dc_legacy)}</b> group must be renamed to "
             f"<b>{esc(dc)}</b>, not deleted.",
             f"{N53} CM-6, SC-7; CIS Control 4, 12; client management standard"),
        ],
        "Threat Protection — IPS & Content Filtering": [
            (f"<b>IPS/IDS</b> (Intrusion Prevention) must be enabled globally "
             f"and applied to the <b>{tz}</b> zone.",
             "PCI DSS 11.5.1; " + N53 + " SI-4; CIS Control 13; FFIEC"),
            (f"<b>Content Filtering</b> must be enabled on the <b>{tz}</b> zone.",
             "PCI DSS 5; CIS Control 9; FFIEC"),
            ("Blocked content-filter categories must be <b>consistent across "
             "all firewalls</b> — if one firewall blocks a category, all must "
             "(strictest firewall is the baseline).",
             "Client standardization policy; CIS Control 9; FFIEC"),
        ],
        "Network Segmentation — VLANs & Trusted LAN": [
            (f"<b>{tz}</b> is the trusted / main internal network. Only trusted "
             f"zones (<b>{trusted}</b>) may reach it. Any other VLAN/zone into "
             f"the {tz} is a red flag.",
             "PCI DSS 1.3, 1.4; " + N53 + " SC-7; CIS Control 12; FFIEC"),
            *vlan_lines,
        ],
        "VPN & Remote Access": [
            ("VPN authentication must integrate with <b>Active Directory / "
             "LDAP</b> or <b>Entra ID</b> (no local-only accounts).",
             "FFIEC; " + N53 + " AC-2; CIS Control 6"),
            (f"If SSL VPN is configured, <b>{mfa}</b> MFA is required. If MFA "
             "will not be added, <b>disable SSL VPN</b> until it is.",
             "FFIEC Authentication (2021); PCI DSS 8.4.2, 8.5; " + N53
             + " IA-2(1)"),
            (f"<b>VPN user-to-user traffic is blocked</b> (intra-zone "
             f"communication off on {vuz}).",
             N53 + " SC-7, AC-4; CIS Control 12; PCI DSS 1.3"),
            (f"The <b>{tz} must not initiate</b> connections to VPN users "
             f"({tz} &rarr; {vuz} blocked). VPN users may reach the {tz} and "
             "specific resources, not the reverse.",
             N53 + " SC-7, AC-4; CIS Control 12"),
        ],
        "Perimeter & External Exposure": [
            ("<b>No WAN-inbound service</b> may be open to any source, except "
             "expected VPN listeners (IKE, SSL VPN).",
             "PCI DSS 1.2, 1.3, 1.4; " + N53 + " SC-7; CIS Control 12"),
            ("The firewall must <b>not answer ping from the Internet (WAN)</b>. "
             "Internal (LAN) ping is allowed and useful for monitoring.",
             N53 + " SC-7; CIS Control 12"),
            (f"Branch-to-branch (<b>WAN &rarr; {tz}</b>) rules must be pinned "
             "to the known branch LAN subnets on both ends (source = other "
             f"branches' LANs, destination = this branch's {tz}) — never 'Any'.",
             "PCI DSS 1.2, 1.3; " + N53 + " SC-7; CIS Control 12"),
        ],
        "Geo-IP Filtering": [
            ("Geo-IP enforcement enabled, with <b>block unknown/unclassified "
             "IPs</b> and <b>botnet filtering</b> on.",
             "FFIEC risk-based controls; defense-in-depth"),
            ("Blocked countries must be <b>consistent across all firewalls</b> "
             "(strictest baseline). Includes high-risk / OFAC-relevant regions.",
             "OFAC sanctions awareness; FFIEC; client standardization"),
        ],
    }


def standards_page():
    content = _standards_content()
    b = ["<main>",
         "<p style='color:#3a4a5a;font-size:14px'>These are the firewall "
         "configuration standards this audit checks against. Values shown "
         "(IP limits, zones, the jumpbox object, expected VLANs) come from "
         "<b>compliance_rules.json</b> — edit that file to change the policy.</p>"]
    for cat, icon in STD_CATEGORIES:
        items = content.get(cat, [])
        b.append(f"<div class='stdcat'><h2>{icon} {esc(cat)}</h2><ul>")
        for req, ref in items:
            b.append(f"<li><div class='req'>{req}</div>"
                     f"<div class='ref'><b>Standards:</b> {esc(ref)}</div></li>")
        b.append("</ul></div>")
    b.append("</main>")
    return page("Firewall Standards / Rules", "".join(b),
                "<span class='sub'>Firewall standards / rules</span>"
                "<span style='flex:1'></span><a href='/'>Home</a>")


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------
ICO_PENCIL = ("<svg viewBox='0 0 24 24'><path d='M17 3a2.83 2.83 0 1 1 4 4"
              "L7.5 20.5 2 22l1.5-5.5L17 3z'/></svg>")
ICO_TRASH = ("<svg viewBox='0 0 24 24'><polyline points='3 6 5 6 21 6'/>"
             "<path d='M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6'/>"
             "<path d='M10 11v6M14 11v6'/>"
             "<path d='M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2'/></svg>")
ICO_CHECK = "<svg viewBox='0 0 24 24'><polyline points='20 6 9 17 4 12'/></svg>"
ICO_X = ("<svg viewBox='0 0 24 24'><line x1='18' y1='6' x2='6' y2='18'/>"
         "<line x1='6' y1='6' x2='18' y2='18'/></svg>")

HOME_JS = """
function flt(){var q=document.getElementById('q').value.toLowerCase();
document.querySelectorAll('#hist tr[data-s]').forEach(function(r){
r.style.display=r.dataset.s.indexOf(q)>=0?'':'none';});}
function delA(id){if(!confirm('Delete this analysis and its reports?'))return;
fetch('/api/delete/'+id,{method:'POST'}).then(function(){location.reload();});}
function renA(id){
  var a=document.getElementById('nm'+id); if(!a)return;
  var td=a.parentNode, tr=td.parentNode, old=a.textContent;
  var box=document.createElement('div'); box.className='ren';
  box.innerHTML="<input type='text' maxlength='120' aria-label='Analysis name'>"
    +"<button class='ico' title='Save (Enter)'>"+ICO_CHECK+"</button>"
    +"<button class='ico' title='Cancel (Esc)'>"+ICO_X+"</button>"
    +"<span class='err'></span>";
  var inp=box.querySelector('input'), btns=box.querySelectorAll('button'),
      err=box.querySelector('.err');
  inp.value=old;
  function done(){td.innerHTML='';td.appendChild(a);}
  function save(){
    var v=inp.value.trim();
    if(!v||v===old){done();return;}
    btns[0].disabled=true; err.textContent='';
    fetch('/api/rename/'+id,{method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({name:v})})
    .then(function(r){return r.json();})
    .then(function(j){
      if(j.error){err.textContent=j.error;btns[0].disabled=false;return;}
      a.textContent=j.name;
      tr.dataset.s=(j.name+' '+(tr.dataset.rest||'')).toLowerCase();
      done();})
    .catch(function(){err.textContent='Rename failed';btns[0].disabled=false;});
  }
  btns[0].onclick=save; btns[1].onclick=done;
  inp.onkeydown=function(e){
    if(e.key==='Enter'){e.preventDefault();save();}
    else if(e.key==='Escape'){done();}};
  td.innerHTML=''; td.appendChild(box); inp.focus(); inp.select();
}
"""


def _month_key(ts):
    return (ts or "")[:7]                       # 'YYYY-MM'


def _month_label(key):
    try:
        return datetime.strptime(key, "%Y-%m").strftime("%b %Y")
    except ValueError:
        return key


def dashboard_data():
    """Everything the dashboard shows, from each company's analyses."""
    conn = db()
    comps = conn.execute("SELECT id,name,nsm_group,firewalls,last_run_at "
                         "FROM companies").fetchall()
    runs = conn.execute(
        "SELECT id,company_id,processed_at,metrics FROM analyses "
        "WHERE company_id IS NOT NULL AND metrics IS NOT NULL "
        "AND processed_at IS NOT NULL ORDER BY processed_at").fetchall()
    pending = conn.execute(
        "SELECT COUNT(*) FROM analyses WHERE metrics IS NULL "
        "AND processed_at IS NOT NULL AND company_id IS NOT NULL"
    ).fetchone()[0]
    conn.close()
    by_comp = {}
    for aid, cid, ts, m in runs:
        try:
            by_comp.setdefault(cid, []).append((ts, aid, json.loads(m)))
        except ValueError:
            pass
    serials, rows = set(), []
    for cid, name, grp, fws, last in comps:
        try:
            fl = json.loads(fws or "[]")
        except ValueError:
            fl = []
        serials |= {f.get("serial") for f in fl if f.get("serial")}
        hist = by_comp.get(cid) or []
        latest = hist[-1] if hist else None
        rows.append({"id": cid, "name": name, "group": grp or "",
                     "n_fw": len(fl), "last": last,
                     "aid": latest[1] if latest else None,
                     "m": latest[2] if latest else None})
    # attention order: criticals, then highs, then mediums, then low score
    rows.sort(key=lambda r: (r["m"] is None,
                             -(r["m"] or {}).get("critical", 0),
                             -(r["m"] or {}).get("high", 0),
                             -(r["m"] or {}).get("medium", 0),
                             (r["m"] or {}).get("score") or 0,
                             r["name"].lower()))
    cur = [r["m"] for r in rows if r["m"]]
    tot = {k: sum(m.get(k, 0) for m in cur)
           for k in ("critical", "high", "medium")}
    # monthly trend: per company, its latest snapshot up to each month's end
    months = sorted({_month_key(ts) for _, _, ts, _ in runs})
    series = []
    if months:
        first = datetime.strptime(months[0], "%Y-%m")
        now = datetime.now()
        y, mth = first.year, first.month
        keys = []
        while (y, mth) <= (now.year, now.month):
            keys.append(f"{y:04d}-{mth:02d}")
            y, mth = (y + 1, 1) if mth == 12 else (y, mth + 1)
        for k in keys[-24:]:
            fws_scores, sev = [], {"critical": 0, "high": 0, "medium": 0}
            ncomp = 0
            for cid, hist in by_comp.items():
                snap = [h for h in hist if _month_key(h[0]) <= k]
                if not snap:
                    continue
                m = snap[-1][2]
                ncomp += 1
                fws_scores += [f["score"] for f in m.get("firewalls", [])]
                for s_ in sev:
                    sev[s_] += m.get(s_, 0)
            if fws_scores:
                series.append({"month": k, "label": _month_label(k),
                               "score": round(sum(fws_scores)
                                              / len(fws_scores), 1),
                               "firewalls": len(fws_scores),
                               "companies": ncomp, **sev})
    analysed = sum(len(m.get("firewalls", [])) for m in cur)
    return {"rows": rows, "tot": tot, "series": series, "serials": serials,
            "analysed": analysed, "pending": pending,
            "n_comp": len(comps), "n_with": len(cur)}


def _score_chart(series):
    """Inline SVG line chart of the monthly overall score (0-100) with a
    hover crosshair + tooltip and a table view."""
    W, H, L, R, T, B = 900, 260, 44, 56, 14, 30
    pw, ph = W - L - R, H - T - B
    n = len(series)

    def x(i):
        return L + (pw / 2 if n == 1 else pw * i / (n - 1))

    def y(v):
        return T + ph * (1 - v / 100.0)
    g = []
    for v in (0, 25, 50, 75, 100):
        g.append(f"<line x1='{L}' x2='{W - R}' y1='{y(v):.1f}' "
                 f"y2='{y(v):.1f}' class='grid'/>"
                 f"<text x='{L - 8}' y='{y(v) + 4:.1f}' class='ax' "
                 f"text-anchor='end'>{v}</text>")
    step = max(1, -(-n // 8))                  # at most ~8 month labels
    for i, p in enumerate(series):
        if i % step == 0 or i == n - 1:
            g.append(f"<text x='{x(i):.1f}' y='{H - 8}' class='ax' "
                     f"text-anchor='middle'>{esc(p['label'])}</text>")
    pts = " ".join(f"{x(i):.1f},{y(p['score']):.1f}"
                   for i, p in enumerate(series))
    if n > 1:
        g.append(f"<polyline points='{pts}' class='ln'/>")
    for i, p in enumerate(series):
        g.append(f"<circle cx='{x(i):.1f}' cy='{y(p['score']):.1f}' r='4' "
                 "class='dot'/>")
    lp = series[-1]
    g.append(f"<text x='{x(n - 1) + 9:.1f}' y='{y(lp['score']) + 4:.1f}' "
             f"class='dl'>{lp['score']:g}</text>")
    g.append(f"<line id='xh' x1='0' x2='0' y1='{T}' y2='{T + ph}' "
             "class='xh' style='display:none'/>")
    hit_w = pw if n == 1 else pw / (n - 1)
    for i in range(n):
        g.append(f"<rect class='hit' data-i='{i}' x='{x(i) - hit_w / 2:.1f}' "
                 f"y='{T}' width='{hit_w:.1f}' height='{ph}'/>")
    rows = "".join(
        f"<tr><td>{esc(p['label'])}</td><td><b>{p['score']:g}</b></td>"
        f"<td>{p['critical']}</td><td>{p['high']}</td><td>{p['medium']}</td>"
        f"<td>{p['firewalls']}</td><td>{p['companies']}</td></tr>"
        for p in series)
    pos = [{"x": round(x(i), 1), "y": round(y(p["score"]), 1)}
           for i, p in enumerate(series)]
    return f"""
<div class='chartwrap'>
<svg viewBox='0 0 {W} {H}' class='chart' role='img'
  aria-label='Overall security score by month'>{''.join(g)}</svg>
<div id='tip' class='tip' style='display:none'></div>
</div>
<details class='tview'><summary>Table view</summary>
<table><tr><th>Month</th><th>Score</th><th>Critical</th><th>High</th>
<th>Medium</th><th>Firewalls</th><th>Companies</th></tr>{rows}</table>
</details>
<script>
(function(){{
var S={json.dumps(series)},P={json.dumps(pos)},W={W};
var svg=document.querySelector('svg.chart'),tip=document.getElementById('tip'),
    xh=document.getElementById('xh');
function hide(){{tip.style.display='none';xh.style.display='none';}}
svg.querySelectorAll('rect.hit').forEach(function(r){{
  r.addEventListener('mouseenter',function(){{
    var i=+r.dataset.i,p=S[i],q=P[i];
    xh.setAttribute('x1',q.x);xh.setAttribute('x2',q.x);xh.style.display='';
    tip.innerHTML='<b>'+p.label+'</b><br>Score <b>'+p.score+'</b> / 100'+
      '<br>'+p.critical+' critical · '+p.high+' high · '+p.medium+' medium'+
      '<br><span class="muted">'+p.firewalls+' firewall(s), '+p.companies+
      ' compan'+(p.companies==1?'y':'ies')+'</span>';
    var sc=svg.getBoundingClientRect().width/W;
    tip.style.display='block';
    var left=q.x*sc+12;
    if(left+tip.offsetWidth>svg.getBoundingClientRect().width)
      left=q.x*sc-tip.offsetWidth-12;
    tip.style.left=left+'px';tip.style.top=Math.max(0,q.y*sc-20)+'px';}});
}});
svg.addEventListener('mouseleave',hide);
}})();
</script>"""


SEV_UI = (("critical", "Critical", "#dc3c3d", "&#9940;"),
          ("high", "High", "#f18a59", "&#9888;"),
          ("medium", "Medium", "#fbb315", "&#9679;"))


def home_page():
    """Dashboard: fleet totals, open issues by severity, the monthly score
    trend and the NSM groups / companies in order of what to fix first."""
    d = dashboard_data()
    tiles = [f"""<div class='tile'><div class='tl'>Firewalls</div>
  <div class='tv'>{len(d['serials'])}</div>
  <div class='ts'>{d['analysed']} in latest runs · {d['n_comp']}
  compan{'y' if d['n_comp'] == 1 else 'ies'}</div></div>"""]
    for k, lbl, col, ic in SEV_UI:
        tiles.append(f"""<div class='tile' style='border-left:4px solid {col}'>
  <div class='tl'><span style='color:{col}'>{ic}</span> {lbl} issues</div>
  <div class='tv'>{d['tot'][k]}</div>
  <div class='ts'>outstanding, latest runs</div></div>""")
    ser = d["series"]
    if ser:
        cur = ser[-1]["score"]
        delta = (f"{cur - ser[-2]['score']:+.1f} vs "
                 f"{ser[-2]['label']}" if len(ser) > 1 else "first month")
        tiles.append(f"""<div class='tile'><div class='tl'>Security score</div>
  <div class='tv'>{cur:g}<small>/100</small></div>
  <div class='ts'>{delta}</div></div>""")
        chart = _score_chart(ser)
    else:
        chart = ("<p class='muted' style='margin:8px 0'>No company runs yet. "
                 "The trend fills in month by month as companies are run.</p>")
    trs = []
    rank = 0
    for r in d["rows"]:
        m = r["m"]
        name = (f"<a href='/company/{r['id']}'><b>{esc(r['name'])}</b></a>"
                + (f"<br><small class='muted'>NSM group {esc(r['group'])}"
                   "</small>" if r["group"] and r["group"].strip().lower()
                   != r["name"].strip().lower() else ""))
        if not m:
            trs.append(f"<tr><td class='muted'>—</td><td>{name}</td>"
                       f"<td>{r['n_fw']}</td><td colspan='4' class='muted'>"
                       f"not run yet</td><td id='lat{r['id']}'><a href="
                       f"'/company/{r['id']}'>run</a></td></tr>")
            continue
        rank += 1
        cells = "".join(
            (f"<td><span class='sv' style='background:{col}'></span>"
             f"<b>{m.get(k, 0)}</b></td>") if m.get(k, 0) else
            "<td class='muted'>0</td>" for k, _, col, _ in SEV_UI)
        sc = m.get("score")
        trs.append(
            f"<tr><td class='muted'>{rank}</td><td>{name}</td>"
            f"<td>{len(m.get('firewalls', []))}</td>{cells}"
            f"<td><div class='sbar'><i style='width:{sc or 0}%'></i></div>"
            f"<b>{sc:g}</b></td>"
            f"<td id='lat{r['id']}'><a href='/analysis/{r['aid']}'>report</a>"
            f"<br><small class='muted'>{esc(r['last'] or '')}</small></td>"
            "</tr>")
    if not trs:
        trs.append("<tr><td colspan='8' class='muted'>No companies yet — "
                   "go to <a href='/companies'>Companies</a> and click "
                   "<b>Create companies from NSM groups</b>.</td></tr>")
    note = (f"<p class='muted' style='font-size:12px'>Calculating scores for "
            f"{d['pending']} earlier analys"
            f"{'is' if d['pending'] == 1 else 'es'}… reload in a moment.</p>"
            if d["pending"] else "")
    scope = _full_run_scope()
    running = FULL_RUN["job"] if (
        FULL_RUN["job"] and JOBS.get(FULL_RUN["job"], {}).get("status")
        == "running") else None
    body = f"""
<main class='wide'>
<div class='bar' style='margin:0 0 12px'>
  <h2 style='margin:0;font-size:16px;flex:1'>Dashboard</h2>
  <button class='btn' id='btnfull'>&#10227; Full run — all companies</button>
</div>
<div id='frm' class='modal' style='display:none' role='dialog'
     aria-modal='true' aria-labelledby='frmt'>
 <div class='mbox'>
  <h3 id='frmt'>Full run — every company</h3>
  <div id='frform'>
   <p>This runs the analysis for <b>{scope['companies']} companies</b>
   ({scope['firewalls']} firewalls), <b>one company at a time</b>: each
   downloads its firewalls' newest NSM backups and gets a new analysis.
   Progress shows live in the <b>Latest</b> column. It adds a data point
   for every company on the monthly trend.</p>
   <label style='margin-top:14px'>To confirm, type
   <code>{FULL_RUN_PHRASE}</code></label>
   <input id='frconf' autocomplete='off' spellcheck='false'
          placeholder='{FULL_RUN_PHRASE}'>
   <div id='frkey' style='display:none;margin-top:12px'>
    <label>New MySonicWall API key</label>
    <input type='password' id='frkeyin' autocomplete='off'
      placeholder='Paste the key (it will be saved securely)'
      style='width:100%;padding:9px 11px;border:1px solid #cdd5dd;
      border-radius:6px;font-size:14px;margin-top:6px'>
   </div>
   <p id='frerr' class='err' style='margin:8px 0 0'></p>
   <div class='bar' style='margin:14px 0 0;justify-content:flex-end'>
    <button class='btn sec' id='frcancel'>Cancel</button>
    <button class='btn danger' id='frgo' disabled>Start full run</button>
   </div>
  </div>
  <div id='frprog' style='display:none'>
   <div class='pbar'><i id='frbar'></i></div>
   <p id='frsum' class='muted' style='margin:6px 0 10px'></p>
   <div id='frlist' class='frlist'></div>
   <div class='bar' style='margin:14px 0 0;justify-content:flex-end'>
    <button class='btn sec' id='frhide'>Hide (keeps running)</button>
    <button class='btn' id='frdone' style='display:none'
            onclick='location.reload()'>Reload dashboard</button>
   </div>
  </div>
 </div>
</div>
<div id='frban' class='banner err' style='display:none'></div>
<div class='tiles'>{''.join(tiles)}</div>
{note}
<div class='panel'>
  <h3>Overall security score by month</h3>
  {chart}
  <p class='muted' style='font-size:12px;margin:8px 0 0'>Score per firewall
  = 100 × 50 ÷ (50 + penalty), penalty = 15 per critical + 8 per high +
  3 per medium + 1 per low issue: 100 means no issues, and every fix raises
  it. The overall score averages every firewall, using each company's latest
  run in that month. Ad-hoc uploads are not included.</p>
</div>
<div class='panel'>
  <h3>NSM groups — most critical first</h3>
  <table><tr><th>#</th><th>Company / NSM group</th><th>Firewalls</th>
  <th>Critical</th><th>High</th><th>Medium</th><th>Score</th><th>Latest</th>
  </tr>{''.join(trs)}</table>
</div>
</main>
<script>
(function(){{
var PHRASE={json.dumps(FULL_RUN_PHRASE)}, RUNNING={json.dumps(running)},
    WATCHING=null;
function $(i){{return document.getElementById(i);}}
var m=$('frm'),lastFocus=null;
function open(){{lastFocus=document.activeElement;m.style.display='flex';
  if($('frform').style.display!=='none'){{$('frconf').value='';
    $('frgo').disabled=true;$('frerr').textContent='';$('frconf').focus();}}}}
function close(){{m.style.display='none';if(lastFocus)lastFocus.focus();}}
$('btnfull').onclick=open;$('frcancel').onclick=close;$('frhide').onclick=close;
m.addEventListener('click',function(e){{if(e.target===m)close();}});
document.addEventListener('keydown',function(e){{
  if(e.key==='Escape'&&m.style.display!=='none')close();}});
$('frconf').oninput=function(){{
  $('frgo').disabled=this.value.trim()!==PHRASE;}};
$('frconf').onkeydown=function(e){{
  if(e.key==='Enter'&&!$('frgo').disabled)$('frgo').click();}};
$('frgo').onclick=async function(){{
  $('frgo').disabled=true;$('frerr').textContent='';
  var r=await fetch('/api/companies/full-run',{{method:'POST',
    headers:{{'Content-Type':'application/json'}},
    body:JSON.stringify({{confirm:$('frconf').value.trim(),
      key:$('frkeyin').value.trim()}})}});
  var j=await r.json();
  if(j.error&&!j.job){{$('frerr').textContent=j.error;
    if(j.need_key){{$('frkey').style.display='block';
      $('frgo').textContent='Save key & start';$('frkeyin').focus();}}
    $('frgo').disabled=$('frconf').value.trim()!==PHRASE;return;}}
  $('frkeyin').value='';
  if(!j.job){{$('frerr').textContent='The app did not start the run '+
    '(HTTP '+r.status+'). Reload the page and try again.';
    $('frgo').disabled=false;return;}}
  watch(j.job);}};
function esc(s){{return String(s==null?'':s).replace(/[&<>"']/g,function(c){{
  return {{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c];}});}}
function cell(c){{
  var td=$('lat'+c.id);if(!td)return;
  var h;
  if(c.status==='waiting')h="<span class='muted'>&#9675; queued</span>";
  else if(c.status==='running')h="<div class='lp'><b class='run'>&#9203; "+
    "running</b> <small>"+esc(c.step||'starting')+"</small><div class='pbar'>"+
    "<i style='width:"+(c.pct||5)+"%'></i></div></div>";
  else if(c.status==='skipped')h="<span class='muted'>&#8212; not run "+
    "(run stopped)</span>";
  else if(c.status==='done')h="<span class='ok'>&#10003;</span> <a href="+
    "'/analysis/"+c.analysis+"'>report</a><br><small class='muted'>"+
    "just now</small>";
  else h="<span class='err' title='"+esc(c.error||'')+"'>&#10007; failed"+
    "</span><br><small class='muted'>"+esc((c.error||'').slice(0,50))+
    "</small>";
  if(td.dataset.h!==h){{td.innerHTML=h;td.dataset.h=h;}}
  var tr=td.parentNode;
  tr.classList.toggle('live',c.status==='running');}}
var ICON={{waiting:'&#9675;',running:'&#9203;',done:'&#10003;',failed:'&#10007;'}};
async function watch(id){{
  WATCHING=id;
  $('frform').style.display='none';$('frprog').style.display='block';
  $('btnfull').textContent='\u23F3 Full run in progress… (show)';
  var j;
  try{{var r=await fetch('/api/job/'+id,{{cache:'no-store'}});j=await r.json();}}
  catch(e){{j=null;}}
  if(!j||j.error==='unknown job'){{
    $('frsum').innerHTML="<span class='err'>Lost track of this run — the "+
      "app was restarted, which stops a run. Start it again.</span>";
    $('btnfull').textContent='\u27F3 Full run — all companies';
    $('frdone').style.display='';$('frhide').textContent='Close';
    WATCHING=null;return;}}
  var pct=j.total?Math.round(100*j.done/j.total):0;
  $('frbar').style.width=pct+'%';
  $('frsum').textContent=(j.status==='running'?'Running — ':'')+
    j.done+' of '+j.total+' companies'+(j.status==='running'?'':' — '+
    (j.status==='done'?'finished':'stopped: '+(j.error||'')));
  (j.companies||[]).forEach(cell);
  $('frlist').innerHTML=(j.companies||[]).map(function(c){{
    return "<div class='fr "+c.status+"'><span>"+ICON[c.status]+"</span> "+
      esc(c.name)+(c.analysis?" <a href='/analysis/"+c.analysis+
      "'>report</a>":"")+(c.error?" <small class='err'>"+esc(c.error)+
      "</small>":"")+"</div>";}}).join('')||
    "<pre style='margin:0'>"+esc(j.log.slice(-6).join(String.fromCharCode(10)))+"</pre>";
  if(j.status==='running'){{setTimeout(function(){{watch(id);}},1000);return;}}
  $('btnfull').textContent='\u27F3 Full run — all companies';
  $('frdone').style.display='';$('frhide').textContent='Close';
  WATCHING=null;
  if(j.status!=='done'){{
    $('frban').innerHTML='&#9888; <b>Full run stopped</b> after '+j.done+
      ' of '+j.total+' companies: '+esc(j.error||'unknown error');
    $('frban').style.display='block';}}
  // refresh tiles, trend and ranking with the new results
  if(j.status==='done'&&m.style.display==='none')
    setTimeout(function(){{location.reload();}},2500);}}
// pick up a run started in another tab/window
async function lookForRun(){{
  if(!WATCHING){{
    try{{var r=await fetch('/api/full-run',{{cache:'no-store'}});
      var j=await r.json();
      if(j.job&&j.status==='running')watch(j.job);}}catch(e){{}}}}
  setTimeout(lookForRun,4000);}}
if(RUNNING){{watch(RUNNING);}}
lookForRun();
}})();
</script>"""
    return page(f"Dashboard — {brand()['name']}", body)


def adhoc_page():
    conn = db()
    rows = conn.execute(
        "SELECT id,name,processed_at,num_firewalls,firewalls FROM analyses "
        "WHERE company_id IS NULL "
        "ORDER BY processed_at DESC, id DESC").fetchall()
    conn.close()
    trs = []
    for rid, name, ts, nf, fws in rows:
        fws = fws or ""
        rest = esc((fws + " " + (ts or "")).lower(), quote=True)
        search = esc(name.lower(), quote=True) + " " + rest
        trs.append(
            f"<tr data-s=\"{search}\" data-rest=\"{rest}\">"
            f"<td><a href='/analysis/{rid}' id='nm{rid}'>{esc(name)}</a></td>"
            f"<td>{esc(ts or '—')}</td><td>{nf or 0}</td>"
            f"<td class='muted'>{esc(fws)}</td>"
            f"<td class='acts'><div class='act'>"
            f"<button class='ico' title='Rename' aria-label='Rename' "
            f"onclick='renA({rid})'>{ICO_PENCIL}</button>"
            f"<button class='ico del' title='Delete' aria-label='Delete' "
            f"onclick='delA({rid})'>{ICO_TRASH}</button>"
            "</div></td></tr>")
    if not trs:
        trs.append("<tr><td colspan='5' class='muted'>No analyses yet — "
                   "click <b>New Analysis</b> to start.</td></tr>")
    body = f"""
<main>
<p style='margin:0 0 14px'><a href='/'>&larr; Dashboard</a></p>
<h2 style='margin:0 0 10px;font-size:16px'>Ad-hoc analyses</h2>
<div class='bar'>
  <input id='q' placeholder='Search analyses by name, firewall, date…'
         oninput='flt()'>
  <a class='btn' href='/new'>+ New Analysis</a>
</div>
<table id='hist'>
<tr><th>Analysis</th><th>Processed</th><th># Firewalls</th><th>Firewalls</th>
<th></th></tr>
{''.join(trs)}
</table>
</main>
<script>
var ICO_CHECK={json.dumps(ICO_CHECK)}, ICO_X={json.dumps(ICO_X)};
{HOME_JS}
</script>"""
    return page(f"Ad-hoc analyses — {brand()['name']}", body,
                "<span class='sub'>Ad-hoc analysis history</span>")


def wizard_page():
    body = """
<main>
<h2 style='margin-top:0'>New analysis</h2>
<label for='name'>1&#41; Name the analysis</label>
<input type='text' id='name' placeholder='e.g. Fidelity — July 2026 audit'>
<label>2&#41; Add the EXP config files (.zip downloads — 10+ supported)</label>
<div id='drop'>Drag &amp; drop the EXP .zip files here, or click to browse</div>
<ul id='list'></ul>
<div class='bar'>
  <span id='count' class='muted'>0 file(s)</span>
  <span style='flex:1'></span>
  <a href='/' style='margin-right:14px'>cancel</a>
  <button class='btn' id='go'>3&#41; Process &amp; build reports</button>
</div>
<div id='status'></div>
</main>
<script>
var files=[];
var drop=document.getElementById('drop');
var picker=document.createElement('input');
picker.type='file';picker.multiple=true;picker.accept='.zip,.exp';
drop.addEventListener('dragover',function(e){e.preventDefault();
drop.classList.add('hov');});
drop.addEventListener('dragleave',function(){drop.classList.remove('hov');});
drop.addEventListener('drop',function(e){e.preventDefault();
drop.classList.remove('hov');addF(e.dataTransfer.files);});
drop.addEventListener('click',function(){picker.click();});
picker.addEventListener('change',function(){addF(picker.files);
picker.value='';});
function addF(fl){for(var i=0;i<fl.length;i++){files.push(fl[i]);}render();}
function rm(i){files.splice(i,1);render();}
function render(){var ul=document.getElementById('list');ul.innerHTML='';
files.forEach(function(f,i){var li=document.createElement('li');
var s=document.createElement('span');
s.textContent=f.name+'  ('+Math.round(f.size/1024)+' KB)';
var b=document.createElement('button');b.textContent='remove';
b.onclick=function(){rm(i);};li.appendChild(s);li.appendChild(b);
ul.appendChild(li);});
document.getElementById('count').textContent=files.length+' file(s)';}
function b64(buf){var s='',b=new Uint8Array(buf);
for(var i=0;i<b.length;i+=32768){
s+=String.fromCharCode.apply(null,b.subarray(i,i+32768));}
return btoa(s);}
document.getElementById('go').addEventListener('click',async function(){
var st=document.getElementById('status');
if(!files.length){st.textContent='Add at least one EXP .zip file first.';
return;}
var btn=this;btn.disabled=true;
st.textContent='Processing '+files.length+' file(s)… this can take a '+
'few seconds per firewall.';
try{
var payload={name:document.getElementById('name').value,files:[]};
for(var i=0;i<files.length;i++){
payload.files.push({name:files[i].name,
data:b64(await files[i].arrayBuffer())});}
var r=await fetch('/api/analyze',{method:'POST',
headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
var j=await r.json();
if(j.id){location='/analysis/'+j.id;}
else{st.textContent='Error: '+(j.error||'unknown');btn.disabled=false;}
}catch(e){st.textContent='Error: '+e;btn.disabled=false;}
});
</script>"""
    return page("New Analysis", body, "<span class='sub'>New analysis</span>")


def _date_str(ts):
    """Analysis processed_at ('YYYY-MM-DD HH:MM') -> 'Sep-04-2026'.
    Falls back to today when the timestamp is missing/unparseable."""
    try:
        dt = datetime.strptime(ts or "", "%Y-%m-%d %H:%M")
    except ValueError:
        dt = datetime.now()
    return dt.strftime("%b-%d-%Y")


def settings_page():
    b = brand()
    logo_prev = (f"<img id='logoImg' src='{esc(b['logo'])}' "
                 f"style='max-height:60px;display:block'>" if b["logo"]
                 else "<img id='logoImg' style='max-height:60px;"
                      "display:none'>")
    none_note = ("" if b["logo"] else
                 "<span id='noLogo' class='muted'>No logo uploaded.</span>")
    body = f"""
<main style='max-width:660px'>
<h2 style='margin-top:0'>Settings</h2>
<div style='background:#fff;border:1px solid #e2e6ea;border-radius:10px;
     padding:20px 22px'>
<h3 style='margin:0 0 4px;font-size:15px'>Branding</h3>
<p class='muted' style='margin:0 0 10px;font-size:13px'>Shown in place of
AuditHat.com across the app, on every report, and on the printed PDF title
page. Applies immediately — no re-run needed.</p>
<label for='bname'>Company name</label>
<input type='text' id='bname' value="{esc(b['name'])}"
       placeholder='AuditHat.com'>
<label for='burl'>Company URL</label>
<input type='text' id='burl' value="{esc(b['url'])}"
       placeholder='https://example.com'>
<label>Logo</label>
<div style='display:flex;gap:14px;align-items:center;min-height:32px'>
{logo_prev}{none_note}
</div>
<div class='bar' style='margin:12px 0 6px'>
<button class='btn' id='pick' style='padding:8px 14px;font-size:13px'>
Upload logo&hellip;</button>
<button class='del' id='rm'>remove logo</button>
</div>
<small>PNG, JPG, SVG or GIF, up to 2&nbsp;MB — automatically converted to
WebP and sized for print on upload. Shown next to the company name in
headers and large on the PDF title page.</small>
</div>
<div class='bar' style='margin-top:18px'>
<span id='status' class='muted'></span>
<span style='flex:1'></span>
<a href='/' style='margin-right:14px'>back</a>
<button class='btn' id='save'>Save settings</button>
</div>
</main>
<script>
var logoVal=null; /* null = keep current, '' = remove, 'data:...' = new */
var picker=document.createElement('input');
picker.type='file';picker.accept='image/*';
document.getElementById('pick').addEventListener('click',function(e){{
e.preventDefault();picker.click();}});
/* re-encode as WebP, capped at 1200x600 (plenty for the print cover);
   falls back to the original data if the browser can't encode WebP */
function toWebp(src,cb){{
var img=new Image();
img.onload=function(){{
try{{
var w=img.naturalWidth||img.width,h=img.naturalHeight||img.height;
if(!w||!h){{cb(src);return;}}
var sc=Math.min(1,1200/w,600/h);
var c=document.createElement('canvas');
c.width=Math.round(w*sc);c.height=Math.round(h*sc);
c.getContext('2d').drawImage(img,0,0,c.width,c.height);
var out=c.toDataURL('image/webp',0.9);
cb(out.indexOf('data:image/webp')===0?out:src);
}}catch(e){{cb(src);}}
}};
img.onerror=function(){{cb(src);}};
img.src=src;
}}
picker.addEventListener('change',function(){{
var f=picker.files[0];if(!f)return;
if(f.size>2*1024*1024){{alert('Logo must be 2 MB or smaller.');return;}}
var r=new FileReader();
r.onload=function(){{toWebp(r.result,function(out){{logoVal=out;
var im=document.getElementById('logoImg');
im.src=logoVal;im.style.display='block';
var n=document.getElementById('noLogo');if(n)n.style.display='none';}});}};
r.readAsDataURL(f);picker.value='';}});
document.getElementById('rm').addEventListener('click',function(e){{
e.preventDefault();logoVal='';
document.getElementById('logoImg').style.display='none';
var n=document.getElementById('noLogo');if(n)n.style.display='';}});
document.getElementById('save').addEventListener('click',function(){{
var p={{name:document.getElementById('bname').value,
url:document.getElementById('burl').value}};
if(logoVal!==null){{p.logo=logoVal;}}
var btn=this;btn.disabled=true;
fetch('/api/settings',{{method:'POST',
headers:{{'Content-Type':'application/json'}},body:JSON.stringify(p)}})
.then(function(r){{return r.json();}}).then(function(j){{
btn.disabled=false;
if(j.ok){{document.getElementById('status').textContent='Saved.';
setTimeout(function(){{location.reload();}},400);}}
else{{alert('Error: '+(j.error||'unknown'));}}
}}).catch(function(e){{btn.disabled=false;alert('Error: '+e);}});
}});
</script>"""
    return page("Settings", body, "<span class='sub'>Settings</span>")


def shell_page(rid):
    conn = db()
    row = conn.execute(
        "SELECT name,processed_at,num_firewalls,firewalls,errors "
        "FROM analyses WHERE id=?", (rid,)).fetchone()
    conn.close()
    if not row:
        return None
    name, ts, nf, fws, errors = row
    try:
        errors = json.loads(errors or "[]")
    except Exception:
        errors = []
    banner = ""
    if errors:
        banner = ("<div class='banner'>&#9888; Notes: "
                  + esc("; ".join(errors)) + "</div>")

    fw_chips = "".join(f"<span class='fw'>{esc(f.strip())}</span>"
                       for f in (fws or "").split(",") if f.strip())
    summary = (f"<div class='summary'>"
               f"<span class='nm'>{esc(name)}</span>"
               f"<span class='meta'>{nf or 0} firewall(s)</span>"
               f"{fw_chips}"
               f"<span class='meta'>processed {esc(ts or '—')}</span>"
               f"<span style='flex:1'></span>"
               f"<button class='btn' id='printr' style='padding:7px 14px;"
               f"font-size:13px'>&#128424; Print report</button>"
               f"<a class='btn' href='/analysis/{rid}/export.html' download "
               f"style='padding:7px 14px;font-size:13px'>&#11015; Export as "
               f"HTML</a>"
               f"<button class='btn' id='rerun' style='padding:7px 14px;"
               f"font-size:13px'>&#8635; Re-run report</button></div>")

    steps = ""
    for i, (t, lbl, desc) in enumerate(REPORTS, 1):
        active = " active" if t == REPORTS[0][0] else ""
        steps += (f"<a href='#' class='step{active}' data-t='{t}'>"
                  f"<span class='num'>{i}</span>"
                  f"<span class='txt'><b>{esc(lbl)}</b>"
                  f"<small>{esc(desc)}</small></span></a>")

    body = f"""
{banner}
{summary}
<div class='layout'>
<nav><div class='navhead'>Audit steps</div>{steps}
<a class='home' href='/'>&larr; All analyses</a></nav>
<iframe id='fr' src='/analysis/{rid}/report/{REPORTS[0][0]}'></iframe>
</div>
<script>
document.querySelectorAll('a.step').forEach(function(a){{
a.addEventListener('click',function(e){{e.preventDefault();
document.querySelectorAll('a.step').forEach(function(x){{
x.classList.remove('active');}});
a.classList.add('active');
document.getElementById('fr').src='/analysis/{rid}/report/'+a.dataset.t;}});
}});
// a fix-matrix / task link in a report: open that report at the ticket
window.addEventListener('message',function(e){{
var d=e.data||{{}},fr=document.getElementById('fr');
if(e.source!==fr.contentWindow||d.type!=='sw-goto')return;
if(!/^[a-z]+$/.test(d.report)||!/^fw\\d+-task\\d+$/.test(d.anchor))return;
var step=document.querySelector("a.step[data-t='"+d.report+"']");
if(!step)return;
document.querySelectorAll('a.step').forEach(function(x){{
x.classList.remove('active');}});
step.classList.add('active');
fr.src='/analysis/{rid}/report/'+d.report+'#'+d.anchor;
}});
document.getElementById('printr').addEventListener('click',function(){{
var w=document.getElementById('fr').contentWindow;
try{{if(w.pdfSave){{w.pdfSave();}}else{{w.focus();w.print();}}}}
catch(e){{alert('Print failed: '+e);}}
}});
document.getElementById('rerun').addEventListener('click',function(){{
var b=this;b.disabled=true;b.textContent='Re-running…';
fetch('/api/rerun/{rid}',{{method:'POST'}}).then(function(r){{
return r.json();}}).then(function(j){{
if(j.ok){{location.reload();}}
else{{alert('Re-run failed: '+(j.error||'unknown'));
b.disabled=false;b.innerHTML='&#8635; Re-run report';}}
}}).catch(function(e){{alert('Re-run failed: '+e);
b.disabled=false;b.innerHTML='&#8635; Re-run report';}});
}});
</script>"""
    return page(f"{name} — reports — {_date_str(ts)}", body,
                "<span class='sub'>Audit report</span>"
                "<span style='flex:1'></span><a href='/'>Home</a>")


# ---------------------------------------------------------------------------
# PDF export (all reports)
# ---------------------------------------------------------------------------
REPORT_SUMMARIES = {
    "differences":
        "A side-by-side comparison of the audited SonicWall firewalls — "
        "device details, per-zone security services, VLANs, management "
        "access, VPN authentication &amp; MFA, local users, licensing, "
        "content filtering and Geo-IP — with every difference highlighted.",
    "compliance":
        "Pass / fail results for each firewall against every standard in "
        "this audit's firewall configuration policy.",
    "findings":
        "Risky and loose firewall rules, externally open ports, and "
        "content-filter &amp; Geo-IP gaps found on each firewall.",
    "summary":
        "An at-a-glance overview of the remediation work — task counts per "
        "firewall, which fixes are shared across the fleet, and a compact "
        "task list per firewall.",
    "remediation":
        "Per-firewall remediation tickets — the concrete tasks, steps and "
        "options to bring each firewall up to standard.",
}


def with_print_cover(doc, rid, key):
    """Inject print CSS plus a print-only AuditHat.com title page (analysis
    name, report title, a short summary of the report, processed date) into
    a stored report page as it is served — so printing always reflects the
    latest re-run. Defines pdfSave() for the shell's Print button; the
    remediation report also keeps its visible Save-as-PDF toolbar."""
    conn = db()
    row = conn.execute("SELECT name,processed_at,firewalls FROM analyses "
                       "WHERE id=?", (rid,)).fetchone()
    conn.close()
    if not row:
        return doc
    name, ts, fws = row
    ts = ts or "—"
    lbl = next((l for k, l, _ in REPORTS if k == key), key.title())
    summary = REPORT_SUMMARIES.get(key, "")
    b = brand()
    js_title = json.dumps(f"{b['name']} - {name} - {lbl} - {_date_str(ts)}")
    logo_img = (f"<img src='{esc(b['logo'])}' style='max-height:150px;"
                f"max-width:480px;margin-bottom:26px'>" if b["logo"] else "")
    url_line = (f"<div style='font-size:13px;color:#7a8794;margin-top:6px'>"
                f"{esc(b['url'])}</div>" if b["url"] else "")
    fw_line = (f"<div style='font-size:14px;color:#7a8794;margin-bottom:8px'>"
               f"Firewalls: {esc(fws)}</div>" if fws else "")
    bar = ""
    if key == "remediation":
        bar = """
<div id='pdfbar'>
<button onclick='pdfSave()'>&#8681; Save as PDF</button>
<span>Adds a title page with the audit name &amp; processed date — choose
&ldquo;Save as PDF&rdquo; as the destination in the print dialog.</span>
</div>"""
    inj = f"""
<style>
#pdfbar{{position:sticky;top:0;z-index:60;display:flex;align-items:center;
  gap:14px;background:#fff;border-bottom:1px solid #e2e6ea;padding:10px 28px}}
#pdfbar button{{background:#0b2540;color:#fff;border:0;border-radius:6px;
  padding:9px 18px;font-size:13.5px;font-weight:600;cursor:pointer}}
#pdfbar button:hover{{background:#123a63}}
#pdfbar span{{font-size:12px;color:#7a8794}}
#pdfcover{{display:none}}
@media print{{
  #pdfbar{{display:none}}
  button{{display:none !important}}
  body{{background:#fff}}
  *{{-webkit-print-color-adjust:exact !important;
     print-color-adjust:exact !important}}
  #pdfcover{{display:flex;flex-direction:column;justify-content:center;
    align-items:center;text-align:center;height:92vh;page-break-after:always}}
  main div[style*='border-radius:10px']{{break-inside:avoid}}
}}
@page{{margin:12mm}}
</style>
{bar}
<div id='pdfcover'>
{logo_img}
<div style='font-size:14px;letter-spacing:3px;font-weight:700;color:#0b5cad;
  text-transform:uppercase'>{esc(b['name'])}</div>
<div style='font-size:36px;font-weight:700;color:#0b2540;margin:16px 0 8px'>
{esc(name)}</div>
<div style='font-size:19px;color:#33465a;margin-bottom:18px'>
Firewall {esc(lbl)} Report</div>
<div style='font-size:14px;color:#3a4a5a;max-width:560px;line-height:1.6;
  margin-bottom:26px'>{summary}</div>
{fw_line}
<div style='font-size:14px;color:#7a8794'>Processed {esc(ts)}</div>
{url_line}
</div>
<script>function pdfSave(){{document.title={js_title};window.print();}}</script>
"""
    return doc.replace("</style>", "</style>" + inj, 1)


def export_page(rid):
    """The whole analysis as ONE self-contained HTML file that looks exactly
    like the analysis page: header, summary bar, left 'Audit steps' nav and
    the report pane. Each report is served the same way the app serves it
    (branding + print cover applied) and embedded via <iframe srcdoc>, so its
    own CSS/scripts stay intact. Only the active report's frame is shown.
    Returns (filename, html) or None if the analysis does not exist."""
    conn = db()
    row = conn.execute("SELECT name,processed_at,num_firewalls,firewalls "
                       "FROM analyses WHERE id=?", (rid,)).fetchone()
    conn.close()
    if not row:
        return None
    name, ts, nf, fws = row
    b = brand()
    steps, frames = [], []
    first = True
    for i, (key, lbl, desc) in enumerate(REPORTS, 1):
        p = os.path.join(ANALYSES_DIR, str(rid), "reports", key + ".html")
        if not os.path.exists(p):
            continue
        with open(p, encoding="utf-8") as fh:
            doc = fh.read()
        doc = with_print_cover(apply_report_branding(doc), rid, key)
        active = " active" if first else ""
        steps.append(f"<a href='#' class='step{active}' data-t='{key}'>"
                     f"<span class='num'>{i}</span>"
                     f"<span class='txt'><b>{esc(lbl)}</b>"
                     f"<small>{esc(desc)}</small></span></a>")
        frames.append(f"<iframe class='rep{active}' data-t='{key}' "
                      f"title='{esc(lbl)}' "
                      f"srcdoc=\"{esc(doc, quote=True)}\"></iframe>")
        first = False
    logo = (f"<img src='{esc(b['logo'])}' style='height:28px;"
            f"align-self:center'>" if b["logo"] else "")
    fw_chips = "".join(f"<span class='fw'>{esc(f.strip())}</span>"
                       for f in (fws or "").split(",") if f.strip())
    exported = datetime.now().strftime("%Y-%m-%d %H:%M")
    doc = f"""<!doctype html><html><head><meta charset='utf-8'>
<meta name='viewport' content='width=device-width,initial-scale=1'>
<title>{esc(name)} — reports — {_date_str(ts or '')}</title>
{APP_CSS}
<style>
.layout iframe.rep{{display:none}}
.layout iframe.rep.active{{display:block}}
</style></head><body>
<header>{logo}<h1>{esc(b['name'])}</h1>
<span class='sub'>SonicWall EXP Audit</span><span class='sub'>Audit report</span>
<span style='flex:1'></span>
<span class='sub'>Exported {esc(exported)}</span></header>
<div class='summary'>
<span class='nm'>{esc(name)}</span>
<span class='meta'>{nf or 0} firewall(s)</span>{fw_chips}
<span class='meta'>processed {esc(ts or '—')}</span>
<span style='flex:1'></span>
<button class='btn' id='printr' style='padding:7px 14px;font-size:13px'>
&#128424; Print report</button></div>
<div class='layout'>
<nav><div class='navhead'>Audit steps</div>{''.join(steps)}
<span class='home'>Exported from {esc(b['name'])}</span></nav>
{''.join(frames)}
</div>
<script>
document.querySelectorAll('a.step').forEach(function(a){{
a.addEventListener('click',function(e){{e.preventDefault();
document.querySelectorAll('a.step').forEach(function(x){{
x.classList.remove('active');}});
a.classList.add('active');
document.querySelectorAll('iframe.rep').forEach(function(f){{
f.classList.toggle('active',f.dataset.t===a.dataset.t);}});}});
}});
// a fix-matrix / task link in a report: show that report at the ticket
window.addEventListener('message',function(e){{
var d=e.data||{{}};if(d.type!=='sw-goto')return;
if(!/^[a-z]+$/.test(d.report)||!/^fw\\d+-task\\d+$/.test(d.anchor))return;
var step=document.querySelector("a.step[data-t='"+d.report+"']");
var f=document.querySelector("iframe.rep[data-t='"+d.report+"']");
if(!step||!f)return;
step.click();
setTimeout(function(){{try{{f.contentWindow.swGoto(d.anchor);}}
catch(err){{}}}},50);
}});
document.getElementById('printr').addEventListener('click',function(){{
var f=document.querySelector('iframe.rep.active');if(!f)return;
var w=f.contentWindow;
try{{if(w.pdfSave){{w.pdfSave();}}else{{w.focus();w.print();}}}}
catch(e){{alert('Print failed: '+e);}}
}});
</script></body></html>"""
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_.") or "analysis"
    return f"{safe}-audit-{_date_str(ts or '')}.html", doc


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------
def api_analyze(body):
    try:
        data = json.loads(body)
    except Exception:
        return 400, {"error": "bad JSON"}
    name = (data.get("name") or "").strip() \
        or "Untitled " + datetime.now().strftime("%Y-%m-%d %H:%M")
    files = data.get("files") or []
    if not files:
        return 400, {"error": "no files uploaded"}
    try:
        blobs = [(f.get("name") or f"file{i}.zip",
                  base64.b64decode(f["data"])) for i, f in enumerate(files)]
    except Exception:
        return 400, {"error": "bad file data"}
    return create_analysis(name, blobs)


SEV_WEIGHTS = {"CRITICAL": 15, "HIGH": 8, "MEDIUM": 3, "LOW": 1}


def compute_metrics(configs):
    """Issue counts and a 0-100 security score per firewall, plus totals.
    penalty = 15 per critical + 8 per high + 3 per medium + 1 per low;
    score = 100 x 50 / (50 + penalty): 100 with no issues, every fix raises
    it and it never bottoms out at 0. A company score is the firewall
    average."""
    fws = []
    for c in configs:
        findings = engine.analyze(c)[1]
        n = {k: 0 for k in SEV_WEIGHTS}
        for f in findings:
            if f["sev"] in n:
                n[f["sev"]] += 1
        pen = sum(SEV_WEIGHTS[k] * v for k, v in n.items())
        score = round(100 * 50 / (50 + pen), 1)
        fws.append({"serial": c.get("serial", ""), "name": c["fw_name"],
                    "critical": n["CRITICAL"], "high": n["HIGH"],
                    "medium": n["MEDIUM"], "low": n["LOW"], "score": score})
    tot = {k: sum(f[k] for f in fws)
           for k in ("critical", "high", "medium", "low")}
    tot["score"] = (round(sum(f["score"] for f in fws) / len(fws), 1)
                    if fws else None)
    tot["firewalls"] = fws
    return tot


def backfill_metrics():
    """Compute metrics for analyses made before metrics were stored, from
    their saved EXP files (runs once in the background at start-up)."""
    conn = db()
    todo = [r[0] for r in conn.execute(
        "SELECT id FROM analyses WHERE metrics IS NULL "
        "AND processed_at IS NOT NULL")]
    conn.close()
    for rid in todo:
        indir = os.path.join(ANALYSES_DIR, str(rid), "input")
        if not os.path.isdir(indir):
            continue
        tmp = tempfile.mkdtemp(prefix="metrics-")
        try:
            with _LOCK:
                engine.setup_rules()
                paths = [os.path.join(indir, f)
                         for f in sorted(os.listdir(indir))]
                configs, _ = engine.process_paths(
                    paths, decoded_dir=tmp,
                    db_path=os.path.join(tmp, "m.db"))
                m = compute_metrics(configs)
            conn = db()
            conn.execute("UPDATE analyses SET metrics=? WHERE id=?",
                         (json.dumps(m), rid))
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"metrics backfill for analysis {rid} failed: {e}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


def create_analysis(name, blobs, company_id=None, notes=None):
    """Store the EXP files [(filename, bytes)], parse them and build the
    reports as a new analysis. notes = extra messages to show with it (e.g.
    firewalls NSM could not back up). Returns (http code, {id} / {error})."""
    with _LOCK:
        conn = db()
        cur = conn.execute(
            "INSERT INTO analyses(name,processed_at,num_firewalls,firewalls,"
            "errors,company_id) VALUES(?,?,?,?,?,?)",
            (name, None, 0, "", "[]", company_id))
        rid = cur.lastrowid
        conn.commit()
        conn.close()

        adir = os.path.join(ANALYSES_DIR, str(rid))
        indir = os.path.join(adir, "input")
        repdir = os.path.join(adir, "reports")
        decdir = os.path.join(adir, "decoded")
        for d in (indir, repdir, decdir):
            os.makedirs(d, exist_ok=True)
        try:
            paths = []
            for i, (fname, data) in enumerate(blobs):
                fn = re.sub(r"[^A-Za-z0-9._-]", "_",
                            os.path.basename(fname or "")) or f"file{i}.zip"
                p = os.path.join(indir, f"{i:02d}_{fn}")
                with open(p, "wb") as fh:
                    fh.write(data)
                paths.append(p)

            engine.setup_rules()
            configs, errors = engine.process_paths(
                paths, decoded_dir=decdir,
                db_path=os.path.join(adir, "sonicwall.db"))
            if not configs:
                raise RuntimeError(
                    "no valid EXP configs — "
                    + "; ".join(f"{a}: {b}" for a, b in errors))
            for t, doc in engine.generate_reports(configs).items():
                with open(os.path.join(repdir, t + ".html"), "w") as fh:
                    fh.write(doc)

            msgs = list(notes or []) + [f"{a}: {b}" for a, b in errors]
            metrics = compute_metrics(configs)
            conn = db()
            conn.execute(
                "UPDATE analyses SET processed_at=?,num_firewalls=?,"
                "firewalls=?,errors=?,metrics=? WHERE id=?",
                (datetime.now().strftime("%Y-%m-%d %H:%M"), len(configs),
                 ", ".join(c["fw_name"] for c in configs),
                 json.dumps(msgs), json.dumps(metrics), rid))
            conn.commit()
            conn.close()
            return 200, {"id": rid}
        except Exception as e:
            shutil.rmtree(adir, ignore_errors=True)
            conn = db()
            conn.execute("DELETE FROM analyses WHERE id=?", (rid,))
            conn.commit()
            conn.close()
            return 400, {"error": str(e)}


def api_settings(body):
    try:
        data = json.loads(body)
    except Exception:
        return 400, {"error": "bad JSON"}
    logo = data.get("logo")
    if logo:
        if not (logo.startswith("data:image/") and ";base64," in logo[:64]):
            return 400, {"error": "logo must be an image file"}
        if len(logo) > 3_000_000:
            return 400, {"error": "logo too large (2 MB max)"}
    with _LOCK:
        s = load_settings()
        b = s.setdefault("branding", {})
        if "name" in data:
            b["name"] = str(data["name"]).strip()[:80]
        if "url" in data:
            b["url"] = str(data["url"]).strip()[:200]
        if logo is not None:
            b["logo"] = logo
        save_settings(s)
    return 200, {"ok": True}


def api_rerun(rid):
    """Re-process an analysis's stored EXP files with the current engine
    code and rewrite its reports in place."""
    adir = os.path.join(ANALYSES_DIR, str(rid))
    indir = os.path.join(adir, "input")
    if not os.path.isdir(indir):
        return 404, {"error": "analysis not found"}
    paths = [os.path.join(indir, f) for f in sorted(os.listdir(indir))
             if not f.startswith(".")]
    if not paths:
        return 400, {"error": "no stored input files for this analysis"}
    with _LOCK:
        try:
            engine.setup_rules()
            configs, errors = engine.process_paths(
                paths, decoded_dir=os.path.join(adir, "decoded"),
                db_path=os.path.join(adir, "sonicwall.db"))
            if not configs:
                raise RuntimeError(
                    "no valid EXP configs — "
                    + "; ".join(f"{a}: {b}" for a, b in errors))
            repdir = os.path.join(adir, "reports")
            os.makedirs(repdir, exist_ok=True)
            for t, doc in engine.generate_reports(configs).items():
                with open(os.path.join(repdir, t + ".html"), "w") as fh:
                    fh.write(doc)
            conn = db()
            prev = conn.execute("SELECT errors FROM analyses WHERE id=?",
                                (rid,)).fetchone()
            try:        # notes from the NSM download are not re-creatable
                kept = [n for n in json.loads((prev or ["[]"])[0] or "[]")
                        if str(n).startswith("NSM: ")]
            except ValueError:
                kept = []
            # processed_at stays: it dates the config snapshot (used by
            # the dashboard's monthly trend)
            conn.execute(
                "UPDATE analyses SET num_firewalls=?,firewalls=?,errors=?,"
                "metrics=? WHERE id=?",
                (len(configs), ", ".join(c["fw_name"] for c in configs),
                 json.dumps(kept + [f"{a}: {b}" for a, b in errors]),
                 json.dumps(compute_metrics(configs)), rid))
            conn.commit()
            conn.close()
            return 200, {"ok": True}
        except Exception as e:
            return 400, {"error": str(e)}


def api_rename(rid, body):
    try:
        data = json.loads(body)
    except Exception:
        return 400, {"error": "bad JSON"}
    name = str(data.get("name") or "").strip()[:120]
    if not name:
        return 400, {"error": "Name cannot be empty"}
    conn = db()
    n = conn.execute("UPDATE analyses SET name=? WHERE id=?",
                     (name, rid)).rowcount
    conn.commit()
    conn.close()
    if not n:
        return 404, {"error": "Analysis not found"}
    return 200, {"ok": True, "name": name}


def api_delete(rid):
    shutil.rmtree(os.path.join(ANALYSES_DIR, str(rid)), ignore_errors=True)
    conn = db()
    conn.execute("DELETE FROM analyses WHERE id=?", (rid,))
    conn.commit()
    conn.close()
    return 200, {"ok": True}


# ---------------------------------------------------------------------------
# HTTP server
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Companies (automatic analysis through SonicWall NSM)
# ---------------------------------------------------------------------------
# NSM sign-ins live only in memory: a browser gets an opaque session id after
# "Connect", reused for the run so the 2FA code is not needed twice. Nothing
# about the password is written to disk.
SESSIONS = {}            # sid -> {"kind", "acct"|"client", "label", "t"}
SESSION_TTL = 7 * 3600
JOBS = {}                # job id -> {"log", "status", "analysis", "error"}
COMPANIES_DIR = os.path.join("data", "companies")

# Where the MySonicWall API key is kept (never in the database or a log):
#   1. MSW_API_KEY environment variable — set by the server's service config
#      (read-only from the app);
#   2. macOS Keychain — on a Mac;
#   3. otherwise a file only the app's user can read: data/secrets/
#      msw_api_key (folder 0700, file 0600).
KC_SERVICE = "AuditHat SonicWall NSM API key"
KC_ACCOUNT = "mysonicwall"
SECRETS_DIR = os.path.join("data", "secrets")
KEY_FILE = os.path.join(SECRETS_DIR, "msw_api_key")


def _key_backend():
    if os.environ.get("MSW_API_KEY", "").strip():
        return "env"
    if sys.platform == "darwin" and shutil.which("security") and \
            os.environ.get("SWAUDIT_KEY_STORE", "") != "file":
        return "keychain"
    return "file"


def key_store_label():
    return {"env": "the server's configuration (MSW_API_KEY)",
            "keychain": "this Mac's Keychain",
            "file": "a protected file on this server"}[_key_backend()]


def kc_available():
    """Can the app save a key the user pastes?"""
    return _key_backend() != "env"


def kc_get():
    b = _key_backend()
    if b == "env":
        return os.environ["MSW_API_KEY"].strip()
    if b == "keychain":
        r = subprocess.run(["security", "find-generic-password", "-s",
                            KC_SERVICE, "-a", KC_ACCOUNT, "-w"],
                           capture_output=True, text=True)
        return (r.stdout.strip() or None) if r.returncode == 0 else None
    try:
        with open(KEY_FILE) as fh:
            return fh.read().strip() or None
    except OSError:
        return None


def kc_set(key):
    b = _key_backend()
    if b == "env":
        return False
    if b == "keychain":
        r = subprocess.run(["security", "add-generic-password", "-U", "-s",
                            KC_SERVICE, "-a", KC_ACCOUNT, "-w", key],
                           capture_output=True, text=True)
        return r.returncode == 0
    os.makedirs(SECRETS_DIR, mode=0o700, exist_ok=True)
    os.chmod(SECRETS_DIR, 0o700)
    tmp = KEY_FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(key.strip())
    os.replace(tmp, KEY_FILE)
    return True


def kc_delete():
    b = _key_backend()
    if b == "keychain":
        subprocess.run(["security", "delete-generic-password", "-s",
                        KC_SERVICE, "-a", KC_ACCOUNT], capture_output=True)
    elif b == "file":
        try:
            os.remove(KEY_FILE)
        except OSError:
            pass


def _session(sid):
    s = SESSIONS.get(sid or "")
    if s and time.time() - s["t"] < SESSION_TTL:
        return s
    SESSIONS.pop(sid or "", None)
    return None


def _new_session(**kw):
    sid = secrets.token_urlsafe(24)
    SESSIONS[sid] = dict(kw, t=time.time())
    return sid


def _sign_in(data, log):
    """Build an NSM sign-in from a request: an API key (typed, or the one
    saved securely) or username + password + 2FA. Returns a session
    dict (not yet stored)."""
    mode = data.get("mode") or "key"
    if mode == "key":
        key = (data.get("key") or "").strip() or kc_get()
        if not key:
            raise nsm_client.NSMError("Enter your MySonicWall API key.")
        acct = nsm_client.MSWAccount(key, log=log)
        acct.tenants()                        # validates the key
        if data.get("key") and data.get("remember"):
            if not kc_set(key):
                log("(could not save the key)")
        return {"kind": "key", "acct": acct,
                "label": "MySonicWall API key"}
    user, pw = (data.get("user") or "").strip(), data.get("password") or ""
    if not user or not pw:
        raise nsm_client.NSMError("Enter your NSM username and password.")
    cl = nsm_client.NSMClient(log=log)
    cl.login(user, pw, data.get("code") or "")
    return {"kind": "password", "client": cl, "label": user}


def _all_devices(sess):
    """(devices, tenants, errors) for a session, every device tagged with
    tenant_serial (API-key mode) and tenant_name."""
    if sess["kind"] == "key":
        acct = sess["acct"]
        devs, errs = acct.devices()
        tenants = [{"serial": t["serial"], "name": t["name"]}
                   for t in acct.tenants()]
        return devs, tenants, errs
    cl = sess["client"]
    names = {t["id"]: t["name"] for t in cl.tenants()}
    devs = cl.devices()
    for d in devs:
        d["tenant_serial"] = ""
        d["tenant_name"] = names.get(d.get("tenant_id"), d.get("tenant_id"))
    tenants = [{"serial": "", "name": n} for n in sorted(set(names.values()))]
    return devs, tenants, {}


def _company(cid):
    conn = db()
    row = conn.execute("SELECT id,name,nsm_url,nsm_user,firewalls,created_at,"
                       "last_run_at,last_status,nsm_group FROM companies "
                       "WHERE id=?", (cid,)).fetchone()
    conn.close()
    if not row:
        return None
    keys = ("id", "name", "nsm_url", "nsm_user", "firewalls", "created_at",
            "last_run_at", "last_status", "nsm_group")
    c = dict(zip(keys, row))
    try:
        c["firewalls"] = json.loads(c["firewalls"] or "[]")
    except ValueError:
        c["firewalls"] = []
    return c


def companies_page():
    conn = db()
    rows = conn.execute(
        "SELECT c.id,c.name,c.firewalls,c.last_run_at,c.last_status,"
        "(SELECT MAX(a.id) FROM analyses a WHERE a.company_id=c.id),"
        "c.nsm_group FROM companies c ORDER BY c.name COLLATE NOCASE"
    ).fetchall()
    conn.close()
    trs = []
    for cid, name, fws, last, status, aid, grp in rows:
        try:
            n = len(json.loads(fws or "[]"))
        except ValueError:
            n = 0
        latest = (f"<a href='/analysis/{aid}'>open latest</a>" if aid
                  else "<span class='muted'>no runs yet</span>")
        sync = (f"<br><small class='muted'>&#128279; NSM group "
                f"{esc(grp)}</small>" if grp else "")
        trs.append(f"<tr><td><a href='/company/{cid}'><b>{esc(name)}</b></a>"
                   f"{sync}</td><td>{n}</td><td>{esc(last or '—')}</td>"
                   f"<td class='muted'>{esc(status or '')}</td>"
                   f"<td>{latest}</td></tr>")
    if not trs:
        trs.append("<tr><td colspan='5' class='muted'>No companies yet — "
                   "click <b>+ New company</b>.</td></tr>")
    body = f"""
<main>
<p style='margin:0 0 14px'><a href='/'>&larr; Dashboard</a></p>
<div class='bar'>
  <h2 style='margin:0;font-size:16px;flex:1'>Companies</h2>
  <button class='btn sec' id='btngroups'>&#9881; Create companies from NSM
  groups</button>
  <a class='btn' href='/company/new'>+ New company</a>
</div>
<div class='panel' id='grpwrap' style='display:none'>
  <h3>Companies from NSM device groups</h3>
  <div id='grpkey' style='display:none;margin-bottom:10px'>
    <input type='password' id='apikey' autocomplete='off'
      placeholder='MySonicWall API key (not saved yet)'
      style='width:100%;padding:9px 11px;border:1px solid #cdd5dd;
      border-radius:6px;font-size:14px;box-sizing:border-box'>
    <label style='display:inline;font-weight:400;font-size:13px'>
      <input type='checkbox' id='remember' checked> Remember it in
      {esc(key_store_label())}</label>
  </div>
  <p id='grpmsg' class='muted' style='margin:0 0 10px'></p>
  <div id='grplist'></div>
  <div class='bar' id='grpbar' style='display:none;margin:12px 0 0'>
    <button class='btn' id='btncreate'>Create / update selected</button>
    <span id='grpres'></span>
  </div>
</div>
<p class='muted' style='margin-top:0'>Each company is a set of firewalls
managed in SonicWall NSM (cloud, US). A run signs in to NSM, takes a fresh
EXP backup of each firewall and builds the analysis automatically.</p>
<div class='bar'><input id='cq' type='search' autocomplete='off'
  placeholder='Search companies by name, NSM group or status…'
  style='flex:1'><span id='cqn' class='muted' style='font-size:13px'></span>
</div>
<table id='ctab'><tr><th>Company</th><th># Firewalls</th><th>Last run</th>
<th>Status</th><th></th></tr>{''.join(trs)}
<tr id='cnone' style='display:none'><td colspan='5' class='muted'>No
companies match.</td></tr></table>
</main>
<script>{GROUPS_JS.replace("__HASKEY__", json.dumps(kc_get() is not None))}
</script>"""
    return page("Companies", body, "<span class='sub'>Automatic analysis"
                "</span>")


GROUPS_JS = r"""
var HASKEY=__HASKEY__, GSID=null, GROUPS=[];
function $(i){return document.getElementById(i);}
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){
  return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
async function post(url,obj){var r=await fetch(url,{method:'POST',
  headers:{'Content-Type':'application/json'},body:JSON.stringify(obj)});
  return r.json();}
function gmsg(t,c){$('grpmsg').className=c||'muted';$('grpmsg').textContent=t;}
async function loadGroups(){
  $('grpwrap').style.display='block';
  var body={mode:'key'};
  if(!HASKEY){var k=$('apikey').value.trim();$('grpkey').style.display='block';
    if(!k){gmsg('Paste your MySonicWall API key, then click the button again.');
      $('apikey').focus();return;}
    body.key=k;body.remember=$('remember').checked;}
  gmsg('Reading firewalls and groups from SonicWall…');
  $('btngroups').disabled=true;
  var j=await post('/api/nsm/groups',body);$('btngroups').disabled=false;
  if(j.error){gmsg(j.error,'err');return;}
  if(j.key_saved){HASKEY=true;$('grpkey').style.display='none';}
  $('apikey').value='';GSID=j.session;GROUPS=j.groups;
  var t=GROUPS.length+' group(s), '+j.total+' firewall(s).';
  if(j.ungrouped)t+=' '+j.ungrouped+' firewall(s) are not in any group (add them to a company by hand).';
  gmsg(t);
  var h="<table><tr><th><input type='checkbox' id='gall'></th><th>NSM group</th>"+
    "<th>Firewalls</th><th>In the app</th></tr>";
  GROUPS.forEach(function(g,i){
    var st=g.company_id?("company exists"+(g.new_count?" — <b>"+g.new_count+
      " new firewall(s) will be added</b>":" — up to date")):
      "<span class='ok'>new company</span>";
    var on=!g.company_id||g.new_count;
    h+="<tr><td><input type='checkbox' class='g' data-i='"+i+"'"+(on?' checked':'')+
      "></td><td><b>"+esc(g.name)+"</b></td><td>"+g.firewalls.length+
      " <small class='muted'>"+esc(g.firewalls.map(function(f){return f.name;}).join(', '))+
      "</small></td><td>"+st+"</td></tr>";});
  $('grplist').innerHTML=h+"</table>";$('grpbar').style.display='flex';
  $('gall').onchange=function(){var v=this.checked;
    document.querySelectorAll('input.g').forEach(function(x){x.checked=v;});};}
async function createSel(){
  var names=[];document.querySelectorAll('input.g:checked').forEach(function(x){
    names.push(GROUPS[+x.dataset.i].name);});
  if(!names.length){$('grpres').textContent='Tick at least one group.';return;}
  $('btncreate').disabled=true;
  var j=await post('/api/companies/from-groups',{session:GSID,groups:names});
  $('btncreate').disabled=false;
  if(j.error){$('grpres').className='err';$('grpres').textContent=j.error;return;}
  $('grpres').className='ok';$('grpres').textContent='Created '+j.created+
    ', updated '+j.updated+'.';setTimeout(function(){location.reload();},900);}
$('btngroups').onclick=loadGroups;$('btncreate').onclick=createSel;
function filterCompanies(){
  var q=$('cq').value.trim().toLowerCase(),words=q.split(/\s+/),
      rows=[].slice.call($('ctab').querySelectorAll('tr')).slice(1)
        .filter(function(r){return r.id!=='cnone'&&r.querySelector('a');}),
      shown=0;
  rows.forEach(function(r){var t=r.textContent.toLowerCase();
    var ok=words.every(function(w){return t.indexOf(w)>=0;});
    r.style.display=ok?'':'none';if(ok)shown++;});
  $('cnone').style.display=(rows.length&&!shown)?'':'none';
  $('cqn').textContent=q?shown+' of '+rows.length:'';
  try{sessionStorage.setItem('cq',$('cq').value);}catch(e){}}
$('cq').oninput=filterCompanies;
try{var _q=sessionStorage.getItem('cq');if(_q){$('cq').value=_q;}}catch(e){}
filterCompanies();
document.addEventListener('keydown',function(e){
  if(e.key==='/'&&document.activeElement.tagName!=='INPUT'){
    e.preventDefault();$('cq').focus();}});
"""


COMPANY_JS = r"""
var CID=__CID__, SAVED=__SAVED__, HASKEY=__HASKEY__, SID=null, DEVICES=null,
    TENANTS=[], MODE=HASKEY?'saved':'key';
var PICKED={};SAVED.forEach(function(f){PICKED[f.serial]=f;});
function $(i){return document.getElementById(i);}
function msg(t,cls){var m=$('nsmmsg');m.className=cls||'muted';m.textContent=t;}
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){
  return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
function setMode(m){MODE=m;
  ['saved','key','pw'].forEach(function(x){var e=$('m_'+x);
    if(e)e.style.display=(x===m?'block':'none');});}
function signin(){
  if(MODE==='saved')return {mode:'key'};
  if(MODE==='key')return {mode:'key',key:$('apikey').value.trim(),
    remember:$('remember')?$('remember').checked:false};
  return {mode:'password',user:$('nsmuser').value.trim(),
    password:$('nsmpass').value,code:$('nsmcode').value.trim()};}
function clearSecrets(){['apikey','nsmpass','nsmcode'].forEach(function(i){
  if($(i))$(i).value='';});}
async function post(url,obj){var r=await fetch(url,{method:'POST',
  headers:{'Content-Type':'application/json'},body:JSON.stringify(obj)});
  return r.json();}
async function connect(){
  msg('Connecting to SonicWall…');$('btnconnect').disabled=true;
  try{var j=await post('/api/nsm/connect',signin());}
  catch(e){msg('Error: '+e,'err');$('btnconnect').disabled=false;return;}
  $('btnconnect').disabled=false;
  if(j.need_code){msg('NSM wants a two-factor code: enter it and Connect again.','err');return;}
  if(j.error){msg(j.error,'err');return;}
  SID=j.session;DEVICES=j.devices;TENANTS=j.tenants||[];clearSecrets();
  if(j.key_saved){HASKEY=true;}
  var t=j.devices.length+' firewall(s) in '+TENANTS.length+' tenant(s).';
  if(j.tenant_errors&&Object.keys(j.tenant_errors).length)
    t+=' Could not read: '+Object.keys(j.tenant_errors).map(function(k){
      return k+' ('+j.tenant_errors[k]+')';}).join(', ')+'.';
  msg('Connected — '+t+' Tick this company’s firewalls, then Save.','ok');
  renderPick();}
// quick-select buttons: one per NSM device group (and per tenant when
// there is more than one tenant)
var QUICK=[];
function tenantButtons(){
  QUICK=[];var groups={};
  DEVICES.forEach(function(d){if(d.group)groups[d.group]=(groups[d.group]||0)+1;});
  Object.keys(groups).sort().forEach(function(g){
    QUICK.push({label:'group '+g,n:groups[g],
      test:function(d){return d.group===g;}});});
  if(TENANTS.length>1)TENANTS.forEach(function(t){
    var n=DEVICES.filter(function(d){return d.tenant_name===t.name;}).length;
    if(n)QUICK.push({label:'tenant '+t.name,n:n,
      test:function(d){return d.tenant_name===t.name;}});});
  return QUICK.map(function(q,i){return "<button class='btn sec small' "+
    "data-t='"+i+"'>+ all in "+esc(q.label)+" ("+q.n+")</button>";}).join('');}
function renderPick(){
  var q=($('fwq').value||'').toLowerCase(),h="<table class='fwpick'><tr><th>"+
   "<input type='checkbox' id='all' title='Tick / untick all shown'></th>"+
   "<th>Firewall</th><th>Group</th><th>Serial</th><th>Model</th>"+
   "<th>Firmware</th><th>Tenant</th><th>Status</th></tr>",shown=0;
  DEVICES.forEach(function(d,i){
    var txt=(d.name+' '+d.serial+' '+d.tenant_name+' '+d.model+' '+
             (d.group||'')).toLowerCase();
    if(q&&txt.indexOf(q)<0)return;shown++;
    h+="<tr><td><input type='checkbox' class='fw' data-i='"+i+"'"+
     (PICKED[d.serial]?' checked':'')+"></td><td><b>"+esc(d.name)+"</b></td><td>"+
     esc(d.group||'')+"</td><td>"+esc(d.serial)+"</td><td>"+esc(d.model)+"</td><td>"+esc(d.firmware)+
     "</td><td>"+esc(d.tenant_name)+"</td><td>"+
     (d.online?"<span class='ok'>online</span>":"<span class='err'>offline</span>")+
     "</td></tr>";});
  $('pick').innerHTML=h+"</table>";$('tenbtns').innerHTML=tenantButtons();
  $('pickwrap').style.display='block';pickedCount();
  function setPick(x){var d=DEVICES[+x.dataset.i];
    if(x.checked)PICKED[d.serial]=d;else delete PICKED[d.serial];pickedCount();}
  document.querySelectorAll('input.fw').forEach(function(x){
    x.onchange=function(){setPick(x);};});
  $('all').onchange=function(){var v=this.checked;
    document.querySelectorAll('input.fw').forEach(function(x){
      x.checked=v;setPick(x);});};
  document.querySelectorAll('#tenbtns button').forEach(function(b){
    b.onclick=function(){var q=QUICK[+b.dataset.t];
      DEVICES.forEach(function(d){if(q.test(d))PICKED[d.serial]=d;});
      renderPick();};});}
function pickedCount(){$('pickcount').textContent=
  Object.keys(PICKED).length+' selected';}
async function save(){
  var name=$('cname').value.trim();
  if(!name){$('savemsg').className='err';$('savemsg').textContent='Enter a company name.';return;}
  var fws=[];for(var k in PICKED){var d=PICKED[k];fws.push({serial:d.serial,
    name:d.name,model:d.model||'',group:d.group||'',
    tenant_serial:d.tenant_serial||'',tenant_name:d.tenant_name||''});}
  var j=await post('/api/company/save',{id:CID,name:name,
    nsm_user:$('nsmuser')?$('nsmuser').value.trim():'',firewalls:fws});
  if(j.error){$('savemsg').className='err';$('savemsg').textContent=j.error;return;}
  if(!CID){location='/company/'+j.id;return;}
  $('savemsg').className='ok';
  $('savemsg').textContent='Saved — '+fws.length+' firewall(s).';
  setTimeout(function(){location.reload();},700);}
async function run(){
  if(!CID){msg('Save the company first.','err');return;}
  var body=SID?{session:SID}:signin();
  $('btnrun').disabled=true;var lg=$('runlog');lg.style.display='block';
  lg.textContent='Starting…\n';
  var j=await post('/api/company/'+CID+'/run',body);
  if(j.error){lg.textContent+=j.error+'\n';$('btnrun').disabled=false;return;}
  clearSecrets();poll(j.job);}
async function poll(id){
  var r=await fetch('/api/job/'+id);var j=await r.json();var lg=$('runlog');
  lg.textContent=j.log.join('\n');lg.scrollTop=lg.scrollHeight;
  if(j.status==='running'){setTimeout(function(){poll(id);},2000);return;}
  $('btnrun').disabled=false;
  if(j.need_code){msg('NSM wants a two-factor code: enter it and Run again.','err');return;}
  if(j.analysis){lg.textContent+='\n\nDone — opening the analysis…';
    setTimeout(function(){location='/analysis/'+j.analysis;},1200);}
  else{lg.textContent+='\n\nFAILED: '+(j.error||'unknown error');}}
async function forgetKey(){
  if(!confirm('Remove the saved MySonicWall API key?'))return;
  await post('/api/nsm/forget',{});location.reload();}
async function delCompany(){
  if(!confirm('Delete this company? Its past analyses are kept (they move to the ad-hoc list).'))return;
  var j=await post('/api/company/'+CID+'/delete',{});
  if(j.ok)location='/companies';}
$('btnconnect').onclick=connect;$('btnsave').onclick=save;
if($('btnrun'))$('btnrun').onclick=run;
$('fwq').oninput=function(){if(DEVICES)renderPick();};
setMode(MODE);
"""


def _signin_panel(c):
    """Sign-in options: saved API key / paste a key / password."""
    has_key = kc_get() is not None
    remember = ("<label style='display:inline;font-weight:400;font-size:13px'>"
                "<input type='checkbox' id='remember' checked> Remember it in "
                f"{esc(key_store_label())}</label>") if kc_available() else (
        "<small class='muted'>(the saved key is set in the server's "
        "configuration; this one is used for this session only)</small>")
    saved = (f"""<div id='m_saved'><p style='margin:0'>&#128273; Using the
  <b>MySonicWall API key saved in {esc(key_store_label())}</b>.
  <a href='#' onclick="setMode('key');return false">use a different key</a>
  {"· <a href='#' onclick='forgetKey();return false' class='err'>forget "
   "key</a>" if kc_available() else ""}
  </p></div>""" if has_key else "")
    return f"""
<div class='panel'>
  <h3>SonicWall sign-in</h3>
  {saved}
  <div id='m_key' style='display:none'>
    <input type='password' id='apikey' autocomplete='off'
      placeholder='MySonicWall API key' style='width:100%;padding:9px 11px;
      border:1px solid #cdd5dd;border-radius:6px;font-size:14px;
      box-sizing:border-box'>
    <div style='margin-top:6px'>{remember}
      <a href='#' style='font-size:13px;margin-left:10px'
         onclick="setMode('pw');return false">sign in with NSM username &amp;
         password instead</a></div>
  </div>
  <div id='m_pw' style='display:none'>
    <div class='grid3'>
      <input id='nsmuser' placeholder='NSM username / email'
             value="{esc(c.get('nsm_user') or '', quote=True)}"
             autocomplete='username'>
      <input id='nsmpass' type='password' placeholder='Password'
             autocomplete='current-password'>
      <input id='nsmcode' placeholder='2FA code' inputmode='numeric'
             autocomplete='one-time-code'>
    </div>
    <div style='margin-top:6px;font-size:13px'>Password and code are used for
    this session only. <a href='#' onclick="setMode('key');return false">use
    an API key instead</a></div>
  </div>
  <div class='bar' style='margin:12px 0 0'>
    <button class='btn sec' id='btnconnect'>Connect &amp; list all firewalls
    </button>
    {"<button class='btn' id='btnrun'>&#9654; Run analysis now</button>"
     if c.get('id') else ""}
    <span id='nsmmsg' class='muted'></span>
  </div>
  <pre id='runlog' style='margin-top:14px'></pre>
</div>""", has_key


def company_page(cid):
    c = _company(cid) if cid else {"id": None, "name": "", "nsm_user": "",
                                    "firewalls": [], "nsm_url": ""}
    if c is None:
        return None
    hist = ""
    if cid:
        conn = db()
        rows = conn.execute(
            "SELECT id,name,processed_at,num_firewalls FROM analyses "
            "WHERE company_id=? ORDER BY id DESC", (cid,)).fetchall()
        conn.close()
        trs = "".join(f"<tr><td><a href='/analysis/{a}'>{esc(n)}</a></td>"
                      f"<td>{esc(t or '—')}</td><td>{nf or 0}</td></tr>"
                      for a, n, t, nf in rows) or (
            "<tr><td colspan='3' class='muted'>No runs yet.</td></tr>")
        hist = ("<div class='panel'><h3>Analysis history</h3><table><tr>"
                "<th>Analysis</th><th>Processed</th><th># Firewalls</th></tr>"
                f"{trs}</table></div>")
    saved = "".join(
        f"<tr><td><b>{esc(f.get('name'))}</b></td><td>{esc(f.get('serial'))}"
        f"</td><td>{esc(f.get('model') or '')}</td>"
        f"<td>{esc(f.get('group') or '')}</td></tr>"
        for f in c["firewalls"]) or (
        "<tr><td colspan='4' class='muted'>None selected yet — connect below "
        "and tick the firewalls.</td></tr>")
    signin, has_key = _signin_panel(c)
    del_link = ("<a href='#' onclick='delCompany();return false' "
                "class='err' style='font-size:13px'>Delete company</a>"
                if cid else "")
    js = (COMPANY_JS.replace("__CID__", json.dumps(cid))
          .replace("__HASKEY__", json.dumps(has_key))
          .replace("__SAVED__",
                   json.dumps(c["firewalls"]).replace("</", "<\\/")))
    body = f"""
<main>
<p style='margin:0 0 14px'><a href='/companies'>&larr; Companies</a></p>
<div class='panel'>
  <h3>Company</h3>
  <input type='text' id='cname' value="{esc(c['name'], quote=True)}"
         placeholder='e.g. Fidelity Bank'>
</div>
<div class='panel'>
  <h3>Firewalls in this company ({len(c['firewalls'])})</h3>
  {(f"<p style='margin:-4px 0 10px;font-size:13px'>&#128279; Linked to NSM "
    f"group <b>{esc(c['nsm_group'])}</b>: each run adds any new firewall "
    "NSM puts in that group.</p>") if c.get('nsm_group') else ""}
  <table><tr><th>Firewall</th><th>Serial</th><th>Model</th><th>Group</th></tr>
  {saved}</table>
</div>
{signin}
<div class='panel' id='pickwrap' style='display:none'>
  <h3>All firewalls in your SonicWall account
    <span id='pickcount' class='muted' style='font-weight:400;font-size:13px'>
    </span></h3>
  <div class='bar'><input id='fwq'
    placeholder='Filter by name, group, serial, model or tenant…'></div>
  <div id='tenbtns' style='margin:-6px 0 10px'></div>
  <div id='pick'></div>
</div>
<div class='bar'>
  <button class='btn' id='btnsave'>Save company</button>
  <span id='savemsg'></span><span style='flex:1'></span>{del_link}
</div>
{hist}
</main>
<script>{js}</script>"""
    return page(c["name"] or "New company", body,
                "<span class='sub'>Automatic analysis — company</span>")


def api_nsm_connect(body):
    data = json.loads(body or b"{}")
    lines = []
    try:
        sess = _sign_in(data, lines.append)
        devs, tenants, terrs = _all_devices(sess)
    except nsm_client.NeedTwoFactor:
        return 200, {"need_code": True}
    except nsm_client.NSMError as e:
        _write_nsm_log("connect", lines)
        return 200, {"error": str(e)}
    _write_nsm_log("connect", lines)
    sid = _new_session(**sess)
    return 200, {"session": sid, "tenants": tenants, "devices": devs,
                 "tenant_errors": terrs,
                 "key_saved": kc_get() is not None}


def _groups_from(devs):
    """{group name: [firewall]} from an NSM device list."""
    groups = {}
    for d in devs:
        g = (d.get("group") or "").strip()
        if g:
            groups.setdefault(g, []).append(d)
    return groups


def api_nsm_groups(body):
    """Preview companies-from-groups: every NSM device group with its
    firewalls, and whether a company for it already exists."""
    data = json.loads(body or b"{}")
    lines = []
    try:
        sess = _sign_in(dict(data, mode="key"), lines.append)
        devs, _, terrs = _all_devices(sess)
    except nsm_client.NSMError as e:
        _write_nsm_log("groups", lines)
        return 200, {"error": str(e)}
    _write_nsm_log("groups", lines)
    sid = _new_session(**sess)
    SESSIONS[sid]["devices"] = devs
    conn = db()
    existing = {}
    for cid, name, grp, fws in conn.execute(
            "SELECT id,name,nsm_group,firewalls FROM companies"):
        try:
            have = {f["serial"] for f in json.loads(fws or "[]")}
        except ValueError:
            have = set()
        existing[(grp or name).strip().lower()] = (cid, have)
    conn.close()
    out = []
    for g, fws in sorted(_groups_from(devs).items(), key=lambda kv:
                         kv[0].lower()):
        cid, have = existing.get(g.lower(), (None, set()))
        out.append({"name": g, "company_id": cid,
                    "new_count": len([f for f in fws
                                      if f["serial"] not in have])
                    if cid else 0,
                    "firewalls": [{"name": f["name"], "serial": f["serial"]}
                                  for f in fws]})
    return 200, {"session": sid, "groups": out, "total": len(devs),
                 "ungrouped": len([d for d in devs if not d.get("group")]),
                 "tenant_errors": terrs, "key_saved": kc_get() is not None}


def api_companies_from_groups(body):
    """Create a company per ticked NSM group (or add the group's new
    firewalls to the existing company for it). Group companies stay linked:
    later runs add firewalls that join the group in NSM."""
    data = json.loads(body or b"{}")
    sess = _session(data.get("session"))
    if not sess or "devices" not in sess:
        return 400, {"error": "Session expired — click the button again."}
    groups = _groups_from(sess["devices"])
    created = updated = 0
    conn = db()
    rows = conn.execute("SELECT id,name,nsm_group,firewalls FROM companies"
                        ).fetchall()
    by_key = {(grp or name).strip().lower(): (cid, fws)
              for cid, name, grp, fws in rows}
    for g in data.get("groups") or []:
        if g not in groups:
            continue
        fresh = [_clean_fw(d) for d in groups[g]]
        hit = by_key.get(g.lower())
        if hit:
            cid, fws = hit
            try:
                cur = json.loads(fws or "[]")
            except ValueError:
                cur = []
            have = {f["serial"] for f in cur}
            add = [f for f in fresh if f["serial"] not in have]
            conn.execute("UPDATE companies SET firewalls=?,nsm_group=? "
                         "WHERE id=?", (json.dumps(cur + add), g, cid))
            updated += 1
        else:
            conn.execute(
                "INSERT INTO companies(name,nsm_url,nsm_user,firewalls,"
                "created_at,nsm_group) VALUES(?,?,?,?,?,?)",
                (g, nsm_client.DEFAULT_BASE, "", json.dumps(fresh),
                 datetime.now().strftime("%Y-%m-%d %H:%M"), g))
            created += 1
    conn.commit()
    conn.close()
    return 200, {"created": created, "updated": updated}


def api_nsm_forget(body):
    kc_delete()
    return 200, {"ok": True}


def _write_nsm_log(kind, lines, cid=None):
    """Keep the (redacted) NSM API exchange for troubleshooting."""
    d = os.path.join(COMPANIES_DIR, str(cid) if cid else "_connect")
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, f"nsm-{kind}-{datetime.now():%Y%m%d-%H%M%S}.log")
    with open(p, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    return p


def _clean_fw(f):
    return {"serial": str(f.get("serial", "")).strip(),
            "name": str(f.get("name") or f.get("serial") or ""),
            "model": str(f.get("model") or ""),
            "group": str(f.get("group") or ""),
            "tenant_serial": str(f.get("tenant_serial") or ""),
            "tenant_name": str(f.get("tenant_name") or "")}


def api_company_save(body):
    data = json.loads(body or b"{}")
    name = (data.get("name") or "").strip()
    if not name:
        return 400, {"error": "company name is required"}
    fws = [_clean_fw(f) for f in (data.get("firewalls") or [])
           if f.get("serial")]
    conn = db()
    if data.get("id"):
        conn.execute("UPDATE companies SET name=?,nsm_user=?,firewalls=? "
                     "WHERE id=?", (name, data.get("nsm_user") or "",
                                    json.dumps(fws), int(data["id"])))
        cid = int(data["id"])
    else:
        cur = conn.execute(
            "INSERT INTO companies(name,nsm_url,nsm_user,firewalls,created_at)"
            " VALUES(?,?,?,?,?)",
            (name, nsm_client.DEFAULT_BASE, data.get("nsm_user") or "",
             json.dumps(fws), datetime.now().strftime("%Y-%m-%d %H:%M")))
        cid = cur.lastrowid
    conn.commit()
    conn.close()
    return 200, {"id": cid}


def api_company_delete(cid):
    conn = db()
    conn.execute("UPDATE analyses SET company_id=NULL WHERE company_id=?",
                 (cid,))
    conn.execute("DELETE FROM companies WHERE id=?", (cid,))
    conn.commit()
    conn.close()
    return 200, {"ok": True}


def api_company_run(cid, body):
    c = _company(cid)
    if not c:
        return 404, {"error": "company not found"}
    if not c["firewalls"] and not c.get("nsm_group"):
        return 400, {"error": "No firewalls selected for this company — "
                              "connect, tick them and Save first."}
    data = json.loads(body or b"{}")
    jid = secrets.token_hex(8)
    job = {"log": [], "status": "running", "analysis": None, "error": None,
           "need_code": False}
    JOBS[jid] = job
    threading.Thread(target=_run_company, daemon=True,
                     args=(job, c, _session(data.get("session")), data)
                     ).start()
    return 200, {"job": jid}


def _locate(acct, fws, log):
    """API-key mode: map each firewall serial to the tenant that holds it
    NOW. Try each firewall's saved tenant first; anything not found there is
    looked up across every tenant (firewalls moved to a new tenant)."""
    tenants = {t["serial"]: t for t in acct.tenants()}
    where, missing = {}, []
    by_tenant = {}
    for f in fws:
        by_tenant.setdefault(f.get("tenant_serial") or "", []).append(f)
    for ts, group in by_tenant.items():
        if ts in tenants:
            devs, errs = acct.devices(only={ts})
            have = {d["serial"]: d for d in devs}
            for f in group:
                if f["serial"] in have:
                    where[f["serial"]] = tenants[ts]
                else:
                    missing.append(f)
        else:
            missing += group
    if missing:
        log(f"Looking up {len(missing)} firewall(s) across all tenants…")
        devs, errs = acct.devices()
        have = {d["serial"]: d for d in devs}
        for f in missing:
            d = have.get(f["serial"])
            if d:
                where[f["serial"]] = tenants[d["tenant_serial"]]
                if f.get("tenant_serial") and \
                        f["tenant_serial"] != d["tenant_serial"]:
                    log(f"{f['name']} moved to tenant '{d['tenant_name']}'")
    return where


FULL_RUN = {"job": None}               # one full run at a time
FULL_RUN_PHRASE = "RUN ALL"


def _full_run_scope():
    conn = db()
    rows = conn.execute("SELECT id,firewalls,nsm_group FROM companies"
                        ).fetchall()
    conn.close()
    comps = fws = 0
    for _, f, grp in rows:
        try:
            n = len(json.loads(f or "[]"))
        except ValueError:
            n = 0
        if n or grp:
            comps += 1
            fws += n
    return {"companies": comps, "firewalls": fws}


def api_full_run(body):
    """Run every company. Gate-kept: the caller must send the exact
    confirmation phrase, a saved API key is required, and only one full run
    may be going at a time."""
    data = json.loads(body or b"{}")
    if (data.get("confirm") or "").strip() != FULL_RUN_PHRASE:
        return 400, {"error": f"Type {FULL_RUN_PHRASE} to confirm."}
    cur = FULL_RUN["job"]
    if cur and JOBS.get(cur, {}).get("status") == "running":
        return 409, {"error": "A full run is already in progress.",
                     "job": cur}
    new_key = (data.get("key") or "").strip()
    if kc_get() is None and not new_key:
        return 400, {"error": "No MySonicWall API key is saved — paste one "
                              "below.", "need_key": True}
    # sign in before anything starts, so a bad key is reported right here
    try:
        sess = _sign_in({"mode": "key", "key": new_key,
                         "remember": bool(new_key)}, lambda l: None)
    except nsm_client.NSMError as e:
        return 400, {"error": f"Could not sign in to SonicWall: {e}",
                     "need_key": "API key" in str(e)}
    # every company is listed as queued before the run starts, so the
    # first progress poll already shows the whole queue
    conn = db()
    ids = [r[0] for r in conn.execute(
        "SELECT id FROM companies ORDER BY name COLLATE NOCASE")]
    conn.close()
    comps = [c for c in (_company(i) for i in ids)
             if c and (c["firewalls"] or c.get("nsm_group"))]
    jid = secrets.token_hex(8)
    JOBS[jid] = {"log": [f"Full run: {len(comps)} companies, one at a "
                         "time."],
                 "status": "running", "analysis": None, "error": None,
                 "need_code": False, "done": 0, "total": len(comps),
                 "companies": [{"id": c["id"], "name": c["name"],
                                "status": "waiting", "analysis": None}
                               for c in comps]}
    FULL_RUN["job"] = jid
    print(f"[full run] started: {len(comps)} companies", flush=True)
    threading.Thread(target=_full_run, daemon=True,
                     args=(JOBS[jid], comps, sess)).start()
    return 200, {"job": jid}


def _full_run(job, comps, sess):
    """One company at a time, using NSM's newest scheduled backups (no
    waiting on NSM). Firewall and backup listings are fetched once and
    shared by every company in the run."""
    def log(line):
        job["log"].append(line)
    try:
        sess["acct"].set_cache(15 * 60)
        for i, c in enumerate(comps):
            row = job["companies"][i]
            row["status"] = "running"
            log(f"[{i + 1}/{len(comps)}] {c['name']}…")
            print(f"[full run] {i + 1}/{len(comps)} {c['name']}", flush=True)
            sub = {"log": [], "status": "running", "analysis": None,
                   "error": None, "need_code": False}
            row["_log"] = sub["log"]               # live, for progress
            row["_n"] = len(c["firewalls"]) or 1
            try:
                _run_company(sub, c, sess, {})
            except Exception as e:                 # keep going
                sub["status"], sub["error"] = "failed", str(e)
            row.pop("_log", None)
            row["analysis"] = sub["analysis"]
            if sub["status"] == "done":
                row["status"] = "done"
                log(f"    done — analysis {sub['analysis']}")
            else:
                row["status"] = "failed"
                row["error"] = sub["error"] or "failed"
                log(f"    FAILED: {row['error']}")
            job["done"] = i + 1
        sess["acct"].set_cache(0)
        ok = sum(1 for r in job["companies"] if r["status"] == "done")
        log(f"Finished: {ok} of {len(comps)} companies analysed.")
        print(f"[full run] finished: {ok} of {len(comps)} analysed",
              flush=True)
        job["status"] = "done"
    except Exception as e:
        job["error"] = str(e)
        job["status"] = "failed"
        log("Error: " + str(e))
        print(f"[full run] stopped: {e}", flush=True)
    for r in job["companies"]:                 # never leave "queued" behind
        if r["status"] in ("waiting", "running"):
            r["status"] = "skipped"


def full_run_view(job):
    """A full-run job for the browser: last log lines and, for the company
    being worked on, its percent + current step."""
    view = dict(job, log=job["log"][-8:], companies=[])
    for r in job["companies"]:
        r2 = {k: v for k, v in r.items() if not k.startswith("_")}
        if r["status"] == "running":
            r2["pct"], r2["step"] = run_progress(
                list(r.get("_log") or []), r.get("_n", 1))
        view["companies"].append(r2)
    return view


def run_progress(lines, n_fw):
    """(percent, short text) for a company run, from its live log."""
    pct, txt = 5, "starting"
    got = 0
    for ln in lines:
        if ln.startswith(("Signing in", "Using the open")):
            pct, txt = 8, "signing in"
        elif ln.startswith(("NSM group", "Looking up")):
            pct, txt = 12, "checking NSM group"
        elif ln.startswith("Requesting"):
            pct, txt = 18, "finding backups"
        elif ln.startswith("Tenant "):
            pct, txt = 25, "listing backups"
        elif ln.startswith("Waiting for fresh"):
            pct, txt = 30, "waiting for NSM backup"
        elif ln.startswith("Downloading EXP"):
            pct, txt = 35, f"downloading 0 of {n_fw}"
        elif ": downloaded " in ln:
            got += 1
            pct = 35 + int(45 * got / max(n_fw, 1))
            txt = f"downloading {got} of {n_fw}"
        elif ln.startswith("Building the analysis"):
            pct, txt = 85, "building analysis"
    return pct, txt


def _run_company(job, c, sess, data):
    log_lines = []

    def log(line):
        job["log"].append(line)
        log_lines.append(line)

    def api_log(line):
        log_lines.append(line)            # full API trace: file only
    tmp = tempfile.mkdtemp(prefix="nsm-")
    status = "FAILED"
    try:
        if sess:
            log(f"Using the open SonicWall session ({sess['label']}).")
        else:
            log("Signing in to SonicWall…")
            sess = _sign_in(data, api_log)
        if sess["kind"] == "key":
            sess["acct"].set_log(api_log)
        else:
            sess["client"]._log = api_log
        fws = c["firewalls"]
        if c.get("nsm_group") and sess["kind"] == "key":
            devs, _ = sess["acct"].devices()
            have = {f["serial"] for f in fws}
            ingrp = [d for d in devs if d.get("group") == c["nsm_group"]]
            add = [_clean_fw(d) for d in ingrp if d["serial"] not in have]
            if add:
                fws = fws + add
                c["firewalls"] = fws
                log(f"NSM group '{c['nsm_group']}': added "
                    + ", ".join(f["name"] for f in add))
                conn = db()
                conn.execute("UPDATE companies SET firewalls=? WHERE id=?",
                             (json.dumps(fws), c["id"]))
                conn.commit()
                conn.close()
            gone = have - {d["serial"] for d in ingrp}
            if gone:
                log(f"Note: {len(gone)} firewall(s) in this company are no "
                    f"longer in NSM group '{c['nsm_group']}' — kept; remove "
                    "them on the company page if they left.")
        names = {f["serial"]: f["name"] for f in fws}
        log(f"Requesting fresh EXP backups for {len(fws)} firewall(s): "
            + ", ".join(f["name"] for f in fws))
        got, errs = {}, {}
        if sess["kind"] == "key":
            where = _locate(sess["acct"], fws, log)
            for f in fws:
                if f["serial"] not in where:
                    errs[f["serial"]] = ("not found in any NSM tenant this "
                                         "API key can see")
            groups = {}
            for s, t in where.items():
                groups.setdefault(t["serial"], (t, []))[1].append(s)
            for t, serials in groups.values():
                log(f"Tenant '{t['name']}': {len(serials)} firewall(s)")
                g, e = nsm_client.fetch_fresh_exps(
                    sess["acct"].client(t), serials, tmp, log)
                got.update(g)
                errs.update(e)
            # remember where each firewall lives now
            changed = False
            for f in fws:
                t = where.get(f["serial"])
                if t and f.get("tenant_serial") != t["serial"]:
                    f["tenant_serial"], f["tenant_name"] = t["serial"], t["name"]
                    changed = True
            if changed:
                conn = db()
                conn.execute("UPDATE companies SET firewalls=? WHERE id=?",
                             (json.dumps(fws), c["id"]))
                conn.commit()
                conn.close()
        else:
            cl = sess["client"]
            cl.use_all_tenants()
            got, errs = nsm_client.fetch_fresh_exps(
                cl, [f["serial"] for f in fws], tmp, log)
        notes, blobs = [], []
        for s, (path, ts, fresh) in got.items():
            with open(path, "rb") as fh:
                blobs.append((f"{names.get(s, s)}_{s}.exp", fh.read()))
            if not fresh:
                age = (time.time() - ts) / 86400
                notes.append(
                    f"NSM: {names.get(s, s)} ({s}): config from NSM's "
                    "scheduled backup of "
                    + time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))
                    + (f" — {age:.0f} days old; check NSM's backup schedule"
                       if age > 7 else ""))
        for s, e in errs.items():
            notes.append(f"NSM: {names.get(s, s)} ({s}): not included — {e}")
            log(f"{names.get(s, s)}: {e}")
        if not blobs:
            raise nsm_client.NSMError("No EXP backups could be downloaded.")
        log(f"Building the analysis from {len(blobs)} EXP file(s)…")
        code_, res = create_analysis(
            f"{c['name']} — {datetime.now():%b %d %Y %H:%M}", blobs,
            company_id=c["id"], notes=notes)
        if code_ != 200:
            raise nsm_client.NSMError(res.get("error") or "analysis failed")
        job["analysis"] = res["id"]
        status = (f"OK — {len(blobs)}/{len(fws)} firewall(s)"
                  + (f", {len(notes)} note(s)" if notes else ""))
        job["status"] = "done"
    except nsm_client.NeedTwoFactor as e:
        job["need_code"] = True
        job["error"] = str(e)
        job["status"] = "failed"
        status = "needs 2FA code"
    except Exception as e:
        job["error"] = str(e)
        job["status"] = "failed"
        status = "FAILED: " + str(e)[:120]
        log("Error: " + str(e))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        p = _write_nsm_log("run", log_lines, c["id"])
        job["log"].append(f"(API log saved: {p})")
    conn = db()
    conn.execute("UPDATE companies SET last_run_at=?,last_status=? WHERE id=?",
                 (datetime.now().strftime("%Y-%m-%d %H:%M"), status, c["id"]))
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# Web login (for running on a server)
# ---------------------------------------------------------------------------
# Accounts live in data/users.json (scrypt password hashes, file 0600) and
# are managed from the command line:  python3 app.py adduser NAME
# Once any account exists — or the app runs with --require-login / on a
# non-loopback address — every page and API call needs a signed-in user.
USERS_FILE = os.path.join("data", "users.json")
WEB_SESSIONS = {}                    # token -> {"user", "t"}
WEB_TTL = 12 * 3600                  # idle sign-out
LOGIN_FAILS = {}                     # "u:name" / "ip:addr" -> [timestamps]
LOCK_MAX, LOCK_WINDOW, LOCK_MINUTES = 10, 15 * 60, 60
MIN_PASSWORD = 14
AUTH = {"forced": False}
COOKIE = "swaudit_sid"
CURRENT = threading.local()          # .user for the request being served
_AUTH_LOCK = threading.Lock()


def _load_users():
    try:
        with open(USERS_FILE) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def _save_users(users):
    os.makedirs(os.path.dirname(USERS_FILE), exist_ok=True)
    tmp = USERS_FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(users, fh, indent=1)
    os.replace(tmp, USERS_FILE)


def _pw_hash(pw, salt):
    return hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 15, r=8, p=1,
                          maxmem=64 * 1024 * 1024, dklen=32)


def set_password(user, pw):
    salt = secrets.token_bytes(16)
    users = _load_users()
    users[user] = {"salt": salt.hex(), "hash": _pw_hash(pw, salt).hex(),
                   "changed": datetime.now().strftime("%Y-%m-%d %H:%M")}
    _save_users(users)


def check_password(user, pw):
    u = _load_users().get(user)
    if not u:
        _pw_hash(pw, b"0" * 16)          # same cost when the user is unknown
        return False
    return hmac.compare_digest(_pw_hash(pw, bytes.fromhex(u["salt"])),
                               bytes.fromhex(u["hash"]))


def auth_required():
    return AUTH["forced"] or bool(_load_users())


def password_problem(pw):
    """The app's own standard: 14+ characters and 3 of 4 character types."""
    if len(pw) < MIN_PASSWORD:
        return f"use at least {MIN_PASSWORD} characters"
    kinds = sum(bool(re.search(p, pw)) for p in
                (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    if kinds < 3:
        return ("mix at least 3 of: lowercase, uppercase, digits, "
                "symbols")
    return None


def _locked(keys):
    now = time.time()
    with _AUTH_LOCK:
        for k in keys:
            fails = [t for t in LOGIN_FAILS.get(k, [])
                     if now - t < LOCK_MINUTES * 60]
            LOGIN_FAILS[k] = fails
            recent = [t for t in fails if now - t < LOCK_WINDOW]
            if len(recent) >= LOCK_MAX:
                return int((max(fails) + LOCK_MINUTES * 60 - now) / 60) + 1
    return 0


def _fail(keys):
    with _AUTH_LOCK:
        for k in keys:
            LOGIN_FAILS.setdefault(k, []).append(time.time())


def login_page(nxt="/"):
    b = brand()
    body = f"""
<main style='max-width:380px;margin-top:8vh'>
<div class='panel'>
  <h3 style='font-size:17px'>Sign in</h3>
  <label>User name</label>
  <input id='u' autocomplete='username' autofocus>
  <label style='margin-top:10px'>Password</label>
  <input id='p' type='password' autocomplete='current-password'>
  <p id='msg' class='err' style='min-height:1em;margin:10px 0'></p>
  <button class='btn' id='go' style='width:100%'>Sign in</button>
</div>
</main>
<script>
var NEXT={json.dumps(nxt)};
async function go(){{
  var b=document.getElementById('go');b.disabled=true;
  var r=await fetch('/login',{{method:'POST',
    headers:{{'Content-Type':'application/json'}},
    body:JSON.stringify({{user:document.getElementById('u').value.trim(),
      password:document.getElementById('p').value}})}});
  var j=await r.json();b.disabled=false;
  if(j.ok){{location=NEXT;return;}}
  document.getElementById('p').value='';
  document.getElementById('msg').textContent=j.error||'Sign-in failed';}}
document.getElementById('go').onclick=go;
document.getElementById('p').onkeydown=function(e){{
  if(e.key==='Enter')go();}};
</script>
<style>main input{{width:100%;padding:9px 11px;border:1px solid #cdd5dd;
border-radius:6px;font-size:14px;margin-top:4px}}
main label{{display:block;font-size:13px;font-weight:600}}</style>"""
    return (f"<!doctype html><meta charset='utf-8'><title>Sign in — "
            f"{esc(b['name'])}</title>{APP_CSS}<header><h1>"
            f"{esc(b['name'])}</h1><span class='sub'>SonicWall EXP Audit"
            f"</span></header>{body}")


def users_cli(argv):
    """python3 app.py adduser|passwd|deluser NAME  /  users"""
    import getpass
    cmd = argv[0]
    if cmd == "users":
        for name, u in sorted(_load_users().items()):
            print(f"{name}   (password set {u.get('changed', '?')})")
        return
    if len(argv) < 2 or not re.fullmatch(r"[A-Za-z0-9._@-]{2,64}", argv[1]):
        raise SystemExit(f"usage: app.py {cmd} NAME  (letters, digits, "
                         "._@- only)")
    name = argv[1]
    users = _load_users()
    if cmd == "deluser":
        if users.pop(name, None) is None:
            raise SystemExit(f"no such user: {name}")
        _save_users(users)
        print(f"Deleted {name}.")
        return
    if cmd == "adduser" and name in users:
        raise SystemExit(f"{name} exists — use: app.py passwd {name}")
    if cmd == "passwd" and name not in users:
        raise SystemExit(f"no such user: {name}")
    pw = getpass.getpass(f"Password for {name}: ")
    bad = password_problem(pw)
    if bad:
        raise SystemExit(f"Password not accepted: {bad}.")
    if getpass.getpass("Again: ") != pw:
        raise SystemExit("Passwords do not match.")
    set_password(name, pw)
    print(f"{'Added' if cmd == 'adduser' else 'Updated'} {name}.")


def _origin_ok(handler):
    """A browser POST must come from this app's own pages (blocks other
    web pages from driving it). Works behind an HTTPS reverse proxy."""
    origin = handler.headers.get("Origin")
    if not origin:
        return True                       # not a browser cross-site request
    host = handler.headers.get("X-Forwarded-Host") or \
        handler.headers.get("Host") or ""
    return origin in (f"http://{host}", f"https://{host}")


def _same_origin(handler):
    """JSON-only + same-origin check for the NSM/company endpoints, so a web
    page elsewhere cannot drive them through the browser."""
    ctype = (handler.headers.get("Content-Type") or "").split(";")[0].strip()
    if ctype != "application/json":
        return False
    return _origin_ok(handler)


class Handler(BaseHTTPRequestHandler):
    server_version = "AuditHat/1.0"

    def log_message(self, fmt, *args):
        pass

    def _send(self, body, code=200, ctype="text/html; charset=utf-8",
              headers=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if ctype.startswith(("text/html", "application/json")) and \
                not any(k.lower() == "cache-control" for k in (headers or {})):
            self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "same-origin")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _client_ip(self):
        ip = self.client_address[0]
        fwd = self.headers.get("X-Forwarded-For")
        if fwd and ip in ("127.0.0.1", "::1"):     # our reverse proxy
            ip = fwd.split(",")[0].strip()
        return ip

    def _https(self):
        return (self.headers.get("X-Forwarded-Proto") == "https"
                or os.environ.get("SWAUDIT_SECURE_COOKIE") == "1")

    def _user(self):
        raw = self.headers.get("Cookie") or ""
        m = re.search(rf"(?:^|;\s*){COOKIE}=([A-Za-z0-9_-]+)", raw)
        if not m:
            return None
        s_ = WEB_SESSIONS.get(m.group(1))
        if not s_ or time.time() - s_["t"] > WEB_TTL \
                or s_["user"] not in _load_users():
            WEB_SESSIONS.pop(m.group(1), None)
            return None
        s_["t"] = time.time()
        return s_["user"]

    def _gate(self, path):
        """True if the request may go on; otherwise sends sign-in."""
        CURRENT.user = None
        if not auth_required() or path == "/login":
            return True
        user = self._user()
        if user:
            CURRENT.user = user
            return True
        if path.startswith("/api/") or self.command == "POST":
            self._json({"error": "Signed out — reload the page and sign "
                                 "in."}, 401)
        else:
            nxt = self.path if self.path.startswith("/") and \
                not self.path.startswith("//") else "/"
            self._send("", 303, headers={
                "Location": "/login?next=" + urllib.parse.quote(nxt)})
        return False

    def _login(self, body):
        try:
            data = json.loads(body or b"{}")
        except ValueError:
            data = {}
        user = str(data.get("user") or "")[:64]
        keys = [f"u:{user.lower()}", f"ip:{self._client_ip()}"]
        wait = _locked(keys)
        if wait:
            return self._json({"error": "Too many failed sign-ins — try "
                                        f"again in {wait} min."}, 429)
        if not check_password(user, str(data.get("password") or "")):
            _fail(keys)
            print(f"[auth] failed sign-in for '{user}' from "
                  f"{self._client_ip()}", flush=True)
            return self._json({"error": "Wrong user name or password."}, 401)
        tok = secrets.token_urlsafe(32)
        WEB_SESSIONS[tok] = {"user": user, "t": time.time()}
        print(f"[auth] {user} signed in from {self._client_ip()}", flush=True)
        ck = (f"{COOKIE}={tok}; Path=/; HttpOnly; SameSite=Strict"
              + ("; Secure" if self._https() else ""))
        return self._send(json.dumps({"ok": True}), 200, "application/json",
                          {"Set-Cookie": ck})

    def _logout(self):
        raw = self.headers.get("Cookie") or ""
        m = re.search(rf"(?:^|;\s*){COOKIE}=([A-Za-z0-9_-]+)", raw)
        if m:
            WEB_SESSIONS.pop(m.group(1), None)
        return self._send(json.dumps({"ok": True}), 200, "application/json",
                          {"Set-Cookie": f"{COOKIE}=; Path=/; Max-Age=0; "
                                         "HttpOnly; SameSite=Strict"})

    def _json(self, obj, code=200):
        self._send(json.dumps(obj), code, "application/json")

    def _read_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        buf = b""
        while len(buf) < n:
            chunk = self.rfile.read(n - len(buf))
            if not chunk:
                break
            buf += chunk
        return buf

    def do_GET(self):
        try:
            path = self.path.split("?", 1)[0]
            if not self._gate(path):
                return
            if path == "/login":
                if not auth_required() or self._user():
                    return self._send("", 303, headers={"Location": "/"})
                q = urllib.parse.parse_qs(self.path.partition("?")[2])
                nxt = (q.get("next") or ["/"])[0]
                if not nxt.startswith("/") or nxt.startswith("//"):
                    nxt = "/"
                return self._send(login_page(nxt))
            if path == "/":
                return self._send(home_page())
            if path == "/new":
                return self._send(wizard_page())
            if path == "/adhoc":
                return self._send(adhoc_page())
            if path == "/companies":
                return self._send(companies_page())
            if path == "/company/new":
                return self._send(company_page(None))
            m = re.fullmatch(r"/company/(\d+)", path)
            if m:
                doc = company_page(int(m.group(1)))
                if doc is None:
                    return self._send("<h3>Company not found. "
                                      "<a href='/companies'>Companies</a></h3>",
                                      404)
                return self._send(doc)
            m = re.fullmatch(r"/api/job/([0-9a-f]+)", path)
            if m:
                job = JOBS.get(m.group(1))
                if not job:
                    return self._json({"error": "unknown job"}, 404)
                if "companies" in job:              # full run: slim view
                    return self._json(full_run_view(job))
                return self._json(job)
            if path == "/api/full-run":
                jid = FULL_RUN["job"]
                job = JOBS.get(jid) if jid else None
                if not job:
                    return self._json({"job": None})
                return self._json(dict(full_run_view(job), job=jid))
            if path == "/standards":
                return self._send(standards_page())
            if path == "/settings":
                return self._send(settings_page())
            m = re.fullmatch(r"/analysis/(\d+)", path)
            if m:
                doc = shell_page(int(m.group(1)))
                if doc is None:
                    return self._send("<h3>Analysis not found. "
                                      "<a href='/'>Home</a></h3>", 404)
                return self._send(doc)
            m = re.fullmatch(r"/analysis/(\d+)/export\.html", path)
            if m:
                res = export_page(int(m.group(1)))
                if res is None:
                    return self._send("<h3>Analysis not found.</h3>", 404)
                fname, doc = res
                return self._send(doc, headers={
                    "Content-Disposition": f'attachment; filename="{fname}"'})
            m = re.fullmatch(r"/analysis/(\d+)/report/([a-z]+)", path)
            if m and m.group(2) in REPORT_KEYS:
                p = os.path.join(ANALYSES_DIR, m.group(1), "reports",
                                 m.group(2) + ".html")
                if os.path.exists(p):
                    with open(p, encoding="utf-8") as fh:
                        doc = fh.read()
                    doc = apply_report_branding(doc)
                    doc = with_print_cover(doc, int(m.group(1)), m.group(2))
                    return self._send(doc)
                return self._send("<h3>Report not found.</h3>", 404)
            return self._send("", 404)
        except Exception as e:
            self._send(f"<pre>Server error: {esc(str(e))}</pre>", 500)

    def do_POST(self):
        try:
            path = self.path.split("?", 1)[0]
            body = self._read_body()
            if not _origin_ok(self):
                return self._json({"error": "forbidden"}, 403)
            if path == "/login":
                return self._login(body)
            if path == "/logout":
                return self._logout()
            if not self._gate(path):
                return
            if path.startswith(("/api/nsm/", "/api/company/",
                                "/api/companies/")):
                if not _same_origin(self):
                    return self._json({"error": "forbidden"}, 403)
                if path == "/api/nsm/connect":
                    return self._json(*reversed(api_nsm_connect(body)))
                if path == "/api/nsm/groups":
                    return self._json(*reversed(api_nsm_groups(body)))
                if path == "/api/companies/full-run":
                    return self._json(*reversed(api_full_run(body)))
                if path == "/api/companies/from-groups":
                    return self._json(*reversed(
                        api_companies_from_groups(body)))
                if path == "/api/nsm/forget":
                    return self._json(*reversed(api_nsm_forget(body)))
                if path == "/api/company/save":
                    return self._json(*reversed(api_company_save(body)))
                m = re.fullmatch(r"/api/company/(\d+)/run", path)
                if m:
                    return self._json(*reversed(
                        api_company_run(int(m.group(1)), body)))
                m = re.fullmatch(r"/api/company/(\d+)/delete", path)
                if m:
                    return self._json(*reversed(
                        api_company_delete(int(m.group(1)))))
            if path == "/api/analyze":
                code, obj = api_analyze(body)
                return self._json(obj, code)
            if path == "/api/settings":
                code, obj = api_settings(body)
                return self._json(obj, code)
            m = re.fullmatch(r"/api/rename/(\d+)", path)
            if m:
                code, obj = api_rename(int(m.group(1)), body)
                return self._json(obj, code)
            m = re.fullmatch(r"/api/delete/(\d+)", path)
            if m:
                code, obj = api_delete(int(m.group(1)))
                return self._json(obj, code)
            m = re.fullmatch(r"/api/rerun/(\d+)", path)
            if m:
                code, obj = api_rerun(int(m.group(1)))
                return self._json(obj, code)
            return self._json({"error": "not found"}, 404)
        except Exception as e:
            self._json({"error": str(e)}, 500)


def main():
    if len(sys.argv) > 1 and sys.argv[1] in ("adduser", "passwd", "deluser",
                                             "users"):
        return users_cli(sys.argv[1:])
    ap = argparse.ArgumentParser(description="SonicWall EXP audit app")
    ap.add_argument("--host", default=os.environ.get("SWAUDIT_HOST", HOST),
                    help="address to listen on (default 127.0.0.1)")
    ap.add_argument("--port", type=int,
                    default=int(os.environ.get("SWAUDIT_PORT") or 0) or None,
                    help="port (default: first free from 8765)")
    ap.add_argument("--require-login", action="store_true",
                    default=os.environ.get("SWAUDIT_REQUIRE_LOGIN") == "1",
                    help="always require sign-in (use on a server)")
    ap.add_argument("--no-browser", action="store_true",
                    default=os.environ.get("SWAUDIT_NO_BROWSER") == "1",
                    help="do not open a web browser")
    args = ap.parse_args()
    loopback = args.host in ("127.0.0.1", "localhost", "::1")
    AUTH["forced"] = args.require_login or not loopback
    if AUTH["forced"] and not _load_users():
        raise SystemExit(
            "Sign-in is required here, but no user exists yet. Create one:\n"
            "    python3 app.py adduser NAME")
    os.makedirs(ANALYSES_DIR, exist_ok=True)
    db().close()
    threading.Thread(target=backfill_metrics, daemon=True).start()
    srv = None
    for port in ([args.port] if args.port else PORTS):
        try:
            srv = ThreadingHTTPServer((args.host, port), Handler)
            break
        except OSError:
            continue
    if srv is None:
        raise SystemExit(f"Cannot listen on {args.host} port "
                         f"{args.port or '8765-8789'}")
    url = f"http://{args.host}:{srv.server_address[1]}"
    print(f"AuditHat.com — SonicWall audit app running at {url}"
          f"{'   (sign-in required)' if auth_required() else ''}"
          "   (Ctrl+C to stop)", flush=True)
    print(f"MySonicWall API key store: {key_store_label()}", flush=True)
    if not loopback:
        print("WARNING: listening on a network address over plain HTTP — "
              "put an HTTPS reverse proxy in front (see README).",
              flush=True)
    if loopback and not args.no_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
