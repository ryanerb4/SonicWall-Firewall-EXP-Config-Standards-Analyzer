#!/usr/bin/env python3
"""
nsm_client.py — minimal SonicWall NSM (Network Security Manager, cloud) API
client for the audit app: log in, list firewalls, and fetch a fresh EXP
configuration backup for each selected firewall.

Endpoints come from NSM's published OpenAPI spec
(https://nsm-uswest.sonicwall.com/api/docs/nsm, gateway base /api/manager):

    POST /auth                              user + password -> bearer token
    POST /tfa/verify                        two-factor code {code, 2faType}
    GET  /tenants, PUT /tenants/active      tenants; [] = all tenants
    GET  /v2/devices/inventory/tenant       firewall inventory
    GET  /reportconfig/taskconfig/metadata  module ids (find the EXP backup one)
    GET  /reportconfig/taskwitharchive      backup schedules + archived files
    POST /reportgenerator/runschedules      run a backup schedule now
    GET  /exptsrbackup/fileList             EXP/TSR backups of one device
    GET  /exptsrbackup/file?id=             download one EXP backup

Response shapes for several of these are not documented, so parsing is
deliberately tolerant, and every call is written to a log (passwords, codes
and tokens redacted) so a real run can be diagnosed. Credentials are never
stored: they live only in memory for the life of a client object.

Stdlib only.
"""

import io
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

# NSM cloud, US region. NSM_BASE_URL overrides it (testing / other regions).
DEFAULT_BASE = os.environ.get("NSM_BASE_URL",
                              "https://nsm-uswest.sonicwall.com")
API = "/api/manager"
TIMEOUT = 60

_SECRET_KEYS = re.compile(r"(?i)(password|passwd|token|authorization|"
                          r"secret|apikey|api_key|api-key|accesscode)")
_BODY_SECRET_KEYS = re.compile(r"(?i)^(code|user)$")    # request bodies only


class NSMError(Exception):
    pass


class NeedTwoFactor(NSMError):
    """Login accepted the password but wants a two-factor code."""


def _redact(obj, body=False):
    if isinstance(obj, dict):
        return {k: ("***" if _SECRET_KEYS.search(str(k))
                    or (body and _BODY_SECRET_KEYS.match(str(k)))
                    # NSM returns the bearer token as a status message
                    or (k == "message" and isinstance(v, str)
                        and len(v) > 20 and " " not in v.strip())
                    else _redact(v, body))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact(x, body) for x in obj]
    if isinstance(obj, str) and len(obj) > 40 and " " not in obj:
        return obj[:6] + "…(redacted)"        # long opaque string: a token?
    return obj


def _walk(obj):
    """Yield every dict nested anywhere in a JSON value."""
    if isinstance(obj, dict):
        yield obj
        for v in obj.values():
            yield from _walk(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk(v)


def _status_msgs(js):
    """All (code, message) pairs from NSM api_status envelopes."""
    out = []
    for d in _walk(js):
        if "message" in d or "code" in d:
            out.append((str(d.get("code", "")), str(d.get("message", ""))))
    return out


def _as_list(js, *keys):
    """Pull the first list out of a response: the response itself, or the
    value under one of keys (searched at any depth)."""
    if isinstance(js, list):
        return js
    for d in _walk(js):
        for k in keys:
            if isinstance(d.get(k), list):
                return d[k]
    return []


class NSMClient:
    def __init__(self, base=DEFAULT_BASE, log=None):
        self.base = base.rstrip("/")
        self.token = None
        self._log = log or (lambda line: None)
        self._ctx = ssl.create_default_context()

    # ------------------------------------------------------------------ http
    def log(self, line):
        self._log(time.strftime("%H:%M:%S ") + line)

    def _req(self, method, path, body=None, headers=None, query=None,
             raw=False, url=None):
        """url: a full URL (MySonicWall calls); else base + /api/manager."""
        shown_path = path if url else API + path
        url = url or (self.base + API + path)
        if query:
            url += "?" + urllib.parse.urlencode(query)
        hdrs = {"Accept": "application/json, */*"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if self.token and not shown_path.startswith("http"):
            hdrs["Authorization"] = "Bearer " + self.token
        hdrs.update(headers or {})
        req = urllib.request.Request(url, data=data, headers=hdrs,
                                     method=method)
        shown = f"{method} {shown_path}" + (
            "?" + urllib.parse.urlencode(query) if query else "")
        extra = {k: v for k, v in (headers or {}).items()}
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT,
                                        context=self._ctx) as r:
                status, rh, payload = r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            status, rh, payload = e.code, dict(e.headers or {}), e.read()
        except urllib.error.URLError as e:
            self.log(f"{shown} -> network error: {e.reason}")
            raise NSMError(f"Cannot reach NSM ({self.base}): {e.reason}")
        ctype = (rh.get("Content-Type") or rh.get("content-type") or "")
        js = None
        if not raw or "json" in ctype:
            try:
                js = json.loads(payload.decode("utf-8", "replace") or "null")
            except ValueError:
                js = None
        body_note = (f" body={json.dumps(_redact(body, True))[:300]}"
                     if body is not None else "")
        hdr_note = f" headers={_redact(extra)}" if extra else ""
        if js is not None:
            resp_note = json.dumps(_redact(js))[:1500]
        else:
            resp_note = f"<{len(payload)} bytes, {ctype or 'no content-type'}>"
        self.log(f"{shown}{hdr_note}{body_note} -> HTTP {status}: {resp_note}")
        return status, rh, payload, js

    def _cached(self, key, fn):
        """Reuse a read-only listing for cache_ttl seconds (set during a
        full run so 40+ companies don't each re-list the whole tenant)."""
        ttl = getattr(self, "cache_ttl", 0)
        if not ttl:
            return fn()
        cache = self.__dict__.setdefault("_cache", {})
        hit = cache.get(key)
        if hit and time.time() - hit[0] < ttl:
            return hit[1]
        val = fn()
        cache[key] = (time.time(), val)
        return val

    def _ok(self, status, js):
        """Only the top-level api_status envelope says whether a call
        failed; data inside a reply can carry its own 'success' flags (e.g.
        a firewall's appliedTemplates) that have nothing to do with it."""
        if status >= 400:
            return False
        if isinstance(js, dict):
            st = js.get("status")
            if isinstance(st, dict) and st.get("success") is False:
                return False
            if js.get("success") is False:
                return False
        return True

    def _fail(self, what, status, js):
        msgs = "; ".join(m for _, m in _status_msgs(js) if m) or f"HTTP {status}"
        raise NSMError(f"{what} failed: {msgs}")

    # ----------------------------------------------------------------- login
    @staticmethod
    def _token_from(rh, js):
        for k in ("Authorization", "authorization", "X-Auth-Token",
                  "x-auth-token"):
            v = rh.get(k)
            if v:
                return v.split(" ", 1)[-1].strip()
        for d in _walk(js):
            for k in ("token", "access_token", "accessToken", "bearerToken"):
                if isinstance(d.get(k), str) and len(d[k]) > 20:
                    return d[k]
        for _, msg in _status_msgs(js):          # NSM puts it in message
            m = msg.strip()
            if len(m) > 30 and " " not in m:
                return m.split(" ", 1)[-1]
        return None

    @staticmethod
    def _wants_tfa(js):
        txt = json.dumps(js or {}).lower()
        return any(k in txt for k in ("tfa", "2fa", "two-factor",
                                      "two factor", "otp", "totp"))

    def login(self, user, password, code=""):
        self.token = None
        st, rh, _, js = self._req("POST", "/auth", {
            "user": user, "password": password, "client": "nsm-api",
            "override": True})
        tok = self._token_from(rh, js)
        tfa = self._wants_tfa(js)
        if not tfa and self._ok(st, js) and tok:
            self.token = tok
            return
        if not tfa:
            self._fail("NSM login", st, js)
        if not code:
            raise NeedTwoFactor("NSM asked for a two-factor code — enter the "
                                "current code from your authenticator / email "
                                "and try again.")
        self.token = tok                 # pre-2FA token, if NSM issued one
        last = None
        for kind in ("totp", "TOTP", "email"):
            st2, rh2, _, js2 = self._req("POST", "/tfa/verify",
                                         {"code": str(code).strip(),
                                          "2faType": kind})
            last = (st2, js2)
            if self._ok(st2, js2):
                self.token = self._token_from(rh2, js2) or tok
                if self.token:
                    return
        self.token = None
        self._fail("Two-factor verification", *last)

    def login_sso(self, tenant_serial, access_code):
        """NSM token for ONE tenant from a MySonicWall access code (the API
        key route: no password, 2FA or external IdP involved)."""
        self.token = None
        st, rh, _, js = self._req("POST", "/auth/sso", {
            "tenantSerial": tenant_serial, "code": access_code,
            "client": "nsm-api"})
        tok = self._token_from(rh, js)
        if not (self._ok(st, js) and tok):
            self._fail(f"NSM sign-in for tenant {tenant_serial}", st, js)
        self.token = tok

    def logout(self):
        if self.token:
            try:
                self._req("DELETE", "/auth")
            except NSMError:
                pass
        self.token = None

    # --------------------------------------------------------------- devices
    def tenants(self):
        st, _, _, js = self._req("GET", "/tenants", query={"size": 1000})
        if not self._ok(st, js):
            self._fail("Listing tenants", st, js)
        return [{"id": str(t.get("id", "")),
                 "name": t.get("alias") or t.get("name") or str(t.get("id")),
                 "serial": t.get("msw_tenant_id") or ""}
                for t in _as_list(js, "tenants", "data", "content")
                if isinstance(t, dict)]

    def use_all_tenants(self):
        st, _, _, js = self._req("PUT", "/tenants/active", {"tenantIDs": []})
        if not self._ok(st, js):
            self.log("(could not set active tenant to ALL — continuing)")

    def devices(self):
        return [dict(d) for d in self._cached("devices", self._devices)]

    def _devices(self):
        """[{serial, name, model, firmware, ip, online, tenant_id}]"""
        self.use_all_tenants()
        out, page = [], 1
        while True:
            st, _, _, js = self._req("GET", "/v2/devices/inventory/tenant",
                                     query={"page": page, "limit": 500})
            if not self._ok(st, js):
                self._fail("Listing firewalls", st, js)
            items = [d for d in _as_list(js, "devices", "data", "content",
                                         "items")
                     if isinstance(d, dict) and d.get("serialNumber")]
            for d in items:
                attrs = d.get("attributes") or {}
                mi = d.get("modelInfo") or {}
                out.append({
                    "serial": d["serialNumber"],
                    "name": d.get("friendlyName") or d["serialNumber"],
                    "model": attrs.get("model") or (mi.get("model")
                                                    if isinstance(mi, dict)
                                                    else "") or "",
                    "firmware": attrs.get("firmware_version") or "",
                    "ip": d.get("ipAddress") or "",
                    "online": bool(d.get("liveStatus")),
                    "tenant_id": str(d.get("tenantId") or ""),
                    "group": d.get("deviceGroupName") or "",
                })
            if len(items) < 500:
                break
            page += 1
        seen, uniq = set(), []
        for d in out:
            if d["serial"] not in seen:
                seen.add(d["serial"])
                uniq.append(d)
        return uniq

    # --------------------------------------------------------------- backups
    def exp_module_id(self):
        return self._cached("module", self._exp_module_id)

    def _exp_module_id(self):
        """moduleUnionId of NSM's EXP backup module (from metadata)."""
        for view in ("Manager", "Firewall", None):
            q = {"view": view} if view else None
            st, _, _, js = self._req("GET", "/reportconfig/taskconfig/metadata",
                                     query=q)
            if not self._ok(st, js):
                continue
            mods = []
            if isinstance(js, dict):
                for k, v in js.items():          # moduleUnionID / ...Id
                    if k.lower() == "moduleunionid" and isinstance(v, list):
                        mods = v
            for m in mods:
                if not isinstance(m, dict):
                    continue
                lbl = f"{m.get('label', '')} {m.get('value', '')}".lower()
                if re.search(r"\bexp\b", lbl) and "tsr" not in lbl:
                    for k in ("id", "value"):
                        try:
                            return int(m.get(k))
                        except (TypeError, ValueError):
                            pass
        return 16          # NSM's documented id for "EXP Backup"

    BACKUP_VIEW = 4         # NSM "view" number for backup schedules/files

    def backup_tasks(self, module_id):
        return self._cached(("tasks", module_id),
                            lambda: self._backup_tasks(module_id))

    def _backup_tasks(self, module_id):
        """NSM schedules that produce EXP backups. Never raises: a firewall
        can still be analysed from its existing backups without them."""
        tasks = []
        st, _, _, js = self._req("GET", "/reportconfig/taskconfig",
                                 query={"view": self.BACKUP_VIEW})
        if self._ok(st, js) and isinstance(js, list):
            tasks = [t for t in js if isinstance(t, dict)]
        if not tasks:
            st, _, _, js = self._req("GET", "/reportconfig/taskwitharchive",
                                     query={"archivedFilesLimit": 50})
            if self._ok(st, js):
                tasks = [t for t in _as_list(js, "tasks", "data", "content")
                         if isinstance(t, dict)]
                if not tasks:
                    tasks = [d for d in _walk(js) if "archiveFiles" in d]

        def is_exp(t):
            if module_id is not None and t.get("moduleUnionId") == module_id:
                return True
            return bool(re.search(r"(?i)\bexp\b", str(t.get("taskName", ""))))
        return [t for t in tasks if is_exp(t)]

    @staticmethod
    def task_serials(task):
        devs = ((task.get("deviceConfig") or {}).get("devices") or [])
        return {str(d.get("serial")) for d in devs if isinstance(d, dict)
                and d.get("level") != "tenant"}

    @staticmethod
    def task_is_tenant_wide(task):
        """A schedule set at tenant level backs up every firewall."""
        devs = ((task.get("deviceConfig") or {}).get("devices") or [])
        return any(isinstance(d, dict) and d.get("level") == "tenant"
                   for d in devs)

    @staticmethod
    def task_id(task):
        tid = task.get("_id") or task.get("scheduleId") or task.get("id")
        if isinstance(tid, dict):
            tid = tid.get("$oid")
        return tid

    def run_task(self, task, module_id):
        tid = self.task_id(task)
        body = {"id": [str(tid)], "runForFailedDevices": False}
        mod = task.get("moduleUnionId", module_id)
        if mod is not None:
            body["moduleUnionId"] = mod
        body["view"] = task.get("view", self.BACKUP_VIEW)
        st, _, _, js = self._req("POST", "/reportgenerator/runschedules", body)
        return self._ok(st, js)

    def all_archives(self, module_id):
        """Every EXP backup file NSM lists (the list covers the whole
        tenant): the raw entries, fetched once and filtered per firewall."""
        def fetch():
            q = {"moduleUnionId": module_id if module_id is not None else 16,
                 "view": self.BACKUP_VIEW}
            st, _, _, js = self._req("GET", "/exptsrbackup/fileList",
                                     query=q)
            return js if self._ok(st, js) else []
        return self._cached(("archives", module_id), fetch)

    def archives(self, serial, module_id, view=None, listing=None):
        """EXP backup files NSM holds for one firewall, newest first:
        [{id, ts (epoch seconds), name, encrypted}]"""
        if listing is None:
            listing = self.all_archives(module_id)
        found = self._archive_entries(listing, serial)
        return sorted(found, key=lambda a: a["ts"], reverse=True)

    def archives_from_tasks(self, tasks, serial):
        found = []
        for t in tasks:
            found += self._archive_entries(t.get("archiveFiles") or [], serial)
        return sorted(found, key=lambda a: a["ts"], reverse=True)

    @staticmethod
    def _archive_entries(js, serial):
        out = []
        for d in _walk(js):
            fid = d.get("fileId") or d.get("_id") or d.get("id")
            if isinstance(fid, dict):
                fid = fid.get("$oid")
            if str(d.get("status", "success")).lower() not in ("success",
                                                               "ok", ""):
                continue
            if d.get("serial") is None and "path" in d:
                continue
            ts = (d.get("generatedTS") or d.get("timestamp") or d.get("ts")
                  or d.get("createdAt"))
            if not fid or ts is None:
                continue
            if d.get("serial") and str(d["serial"]) != serial:
                continue
            if str(d.get("tsr_scan_status", "disabled")) not in ("disabled",
                                                                 "", "NA"):
                continue                       # a TSR, not an EXP
            path = str(d.get("path") or d.get("fileName") or "")
            if path and re.search(r"(?i)\.(wri|tsr|txt|pdf)$", path):
                continue
            try:
                ts = float(ts)
            except (TypeError, ValueError):
                continue
            if ts > 1e12:                      # milliseconds
                ts /= 1000.0
            out.append({"id": str(fid), "ts": ts, "name": path,
                        "encrypted": bool(d.get("encrypted"))})
        return out

    def download(self, serial, file_id):
        st, rh, payload, js = self._req(
            "GET", "/exptsrbackup/file", query={"id": file_id},
            headers={"X-DEVICE-ID": serial}, raw=True)
        if st >= 400 or (js is not None and not self._ok(st, js)):
            # the file may be wrapped in JSON (base64 / text field)
            if js is None:
                self._fail("Downloading backup", st, js)
        if js is None and payload[:2] == b"PK":
            # NSM serves the backup as a ZIP holding the .exp
            try:
                z = zipfile.ZipFile(io.BytesIO(payload))
                mem = [i for i in z.infolist()
                       if i.filename.lower().endswith(".exp")] or z.infolist()
                if mem[0].flag_bits & 1:
                    raise NSMError("the backup ZIP is password-protected; "
                                   "set NSM backups to unencrypted EXP")
                return z.read(mem[0])
            except zipfile.BadZipFile:
                self._fail("Downloading backup (bad ZIP)", st, js)
        if js is not None:
            for d in _walk(js):
                for k in ("file", "data", "content", "exp", "fileContent"):
                    v = d.get(k)
                    if isinstance(v, str) and len(v) > 1000:
                        return v.encode()
            self._fail("Downloading backup (no file in response)", st, js)
        return payload


MSW_BASE = os.environ.get("MSW_BASE_URL", "https://api.mysonicwall.com")


class MSWAccount:
    """MySonicWall API key -> the account's NSM cloud tenants -> one NSM
    session per tenant (SonicWall KB 'NSM Cloud - Getting token for MSW and
    NSM APIs'). The key itself is only held in memory here."""

    def __init__(self, api_key, nsm_base=DEFAULT_BASE, msw_base=MSW_BASE,
                 log=None):
        self._key = api_key.strip()
        self.nsm_base = nsm_base
        self.msw = msw_base.rstrip("/")
        self._log = log or (lambda line: None)
        self._http = NSMClient(nsm_base, log=self._relay)
        self._tenants = None
        self._clients = {}

    def _relay(self, line):
        self._log(line)

    def set_log(self, log):
        self._log = log or (lambda line: None)
        for c in self._clients.values():
            c._log = self._relay

    def _msw_call(self, method, path, body=None):
        st, _, _, js = self._http._req(
            method, path, body, url=self.msw + path,
            headers={"X-api-key": self._key})
        if st == 401 or st == 403:
            raise NSMError("MySonicWall rejected the API key (HTTP "
                           f"{st}). Check the key, and that SonicWall has "
                           "enabled API access for your account.")
        if st >= 400 or js is None:
            msgs = "; ".join(m for _, m in _status_msgs(js) if m)
            raise NSMError(f"MySonicWall {path} failed: "
                           + (msgs or f"HTTP {st}"))
        return js

    def tenants(self, refresh=False):
        """[{id (productGroupID), serial (NSM tenant serial), name}]"""
        if self._tenants is not None and not refresh:
            return self._tenants
        js = self._msw_call("GET", "/api/hgms/get-cloud-tenants")
        out = []
        for t in _as_list(js, "arrTenants", "tenants", "content"):
            if not isinstance(t, dict):
                continue
            pid = t.get("productGroupID") or t.get("productGroupId") or ""
            serials = [c.get("tenantSerial")
                       for c in (t.get("cloudServices") or [])
                       if isinstance(c, dict) and c.get("tenantSerial")]
            serial = t.get("tenantSerial") or (serials[0] if serials else "")
            name = (t.get("tenantName") or t.get("productGroupName")
                    or t.get("name") or serial or str(pid))
            if pid and serial:
                out.append({"id": str(pid), "serial": str(serial),
                            "name": str(name)})
        if not out:
            raise NSMError("MySonicWall returned no NSM cloud tenants for "
                           "this API key.")
        self._tenants = out
        return out

    def client(self, tenant):
        """Signed-in NSMClient for a tenant dict (cached)."""
        if tenant["serial"] in self._clients:
            return self._clients[tenant["serial"]]
        js = self._msw_call("POST", "/api/generate-cscaccesscode",
                            {"tenantId": tenant["id"],
                             "tileName": "ISNSMSAFEENABLED"})
        code = None
        for d in _walk(js):
            if isinstance(d.get("accessCode"), str):
                code = d["accessCode"]
                break
        if not code:
            raise NSMError(f"No NSM access code for tenant {tenant['name']}")
        c = NSMClient(self.nsm_base, log=self._relay)
        c.login_sso(tenant["serial"], code)
        c.cache_ttl = getattr(self, "cache_ttl", 0)
        self._clients[tenant["serial"]] = c
        return c

    def set_cache(self, ttl):
        """Cache read-only listings for ttl seconds (0 = off)."""
        self.cache_ttl = ttl
        for c in self._clients.values():
            c.cache_ttl = ttl
            c.__dict__.pop("_cache", None)

    def devices(self, only=None):
        """Firewalls across tenants (or only the tenant serials given),
        each tagged with tenant_serial / tenant_name. Returns (devices,
        {tenant name: error})."""
        devs, errs = [], {}
        for t in self.tenants():
            if only is not None and t["serial"] not in only:
                continue
            try:
                for d in self.client(t).devices():
                    d["tenant_serial"] = t["serial"]
                    d["tenant_name"] = t["name"]
                    devs.append(d)
            except NSMError as e:
                errs[t["name"]] = str(e)
                self._relay(f"tenant '{t['name']}': {e}")
        return devs, errs


def fetch_fresh_exps(client, serials, dest_dir, log, wait_minutes=10,
                     poll_seconds=20):
    """For each firewall serial, get an EXP backup from NSM.

    - A schedule set up for specific firewalls is run now and the app waits
      for its fresh backup.
    - A tenant-wide schedule (backs up EVERY firewall in the tenant) is not
      triggered — that would back up the whole fleet for one company; its
      newest scheduled backup is used and its date reported.
    - Otherwise the newest existing backup is used.

    Returns ({serial: (path, ts, fresh_bool)}, {serial: error})."""
    t0 = time.time() - 5
    mod = client.exp_module_id()
    log(f"EXP backup module id: {mod}")
    tasks = [t for t in client.backup_tasks(mod) if not t.get("disabled")]
    log(f"EXP backup schedules in NSM: {len(tasks)}")
    want = set(serials)
    run_ok = set()
    for t in tasks:
        name = t.get("taskName", "?")
        if client.task_is_tenant_wide(t):
            last = t.get("lastRunTS")
            when = (time.strftime("%Y-%m-%d %H:%M", time.localtime(last))
                    if isinstance(last, (int, float)) and last > 0 else "?")
            log(f"Schedule '{name}' backs up the whole tenant (last run "
                f"{when}) — not triggered; using its newest backups")
            continue
        covers = client.task_serials(t) & want
        if not covers:
            continue
        if client.run_task(t, mod):
            run_ok |= covers
            log(f"Started backup schedule '{name}' for "
                f"{', '.join(sorted(covers))}")
        else:
            log(f"Could not start backup schedule '{name}' (a read-only "
                "account may not be allowed to) — using the newest existing "
                "backups instead")
    results, errors = {}, {}
    pending = run_ok & want
    deadline = time.time() + wait_minutes * 60
    while pending and time.time() < deadline:
        listing = client.all_archives(mod)
        for s in sorted(pending):
            fresh = [a for a in client.archives(s, mod, listing=listing)
                     if a["ts"] >= t0]
            if fresh:
                results[s] = (fresh[0], True)
                pending.discard(s)
        if pending:
            log(f"Waiting for fresh backups: {', '.join(sorted(pending))}")
            time.sleep(poll_seconds)
    # newest existing backup for the rest
    listing = client.all_archives(mod)
    for s in serials:
        if s in results:
            continue
        arcs = client.archives(s, mod, listing=listing)
        if arcs:
            results[s] = (arcs[0], False)
        else:
            errors[s] = ("NSM has no EXP backup for this firewall. In NSM, "
                         "make sure a scheduled EXP backup includes it, then "
                         "run again.")
    log(f"Downloading EXP files for these {len(results)} firewall(s) only "
        "(other firewalls in NSM are not downloaded)")
    out = {}
    for s, (arc, fresh) in results.items():
        if s not in want:                      # never fetch other firewalls
            continue
        try:
            data = client.download(s, arc["id"])
            if not re.match(rb"\s*[A-Za-z0-9+/=]{20}", data[:64]) and \
                    b"=" not in data[:200]:
                raise NSMError("the downloaded backup is not a readable EXP "
                               "(encrypted?); set NSM backups to plain EXP")
            path = os.path.join(dest_dir, f"{s}.exp")
            with open(path, "wb") as fh:
                fh.write(data)
            out[s] = (path, arc["ts"], fresh)
            log(f"{s}: downloaded {'fresh' if fresh else 'newest NSM'} backup "
                f"from {time.strftime('%Y-%m-%d %H:%M', time.localtime(arc['ts']))}"
                f" ({len(data)} bytes)")
        except NSMError as e:
            errors[s] = str(e)
    return out, errors
