#!/usr/bin/env python3
"""keyz - a tiny local manager for generic passwords / API keys in the macOS keychain.

Run:  .venv/bin/python keyz.py                 menu bar app (needs rumps + cryptography, see install.sh)
      .venv/bin/python keyz.py --backup        encrypted backup to iCloud Drive now
                                               (the menu bar app also backs up on every change)
      .venv/bin/python keyz.py --restore FILE  restore a .keyzbak backup
      python3 keyz.py --web                     browser-only mode, zero dependencies

Talks to the keychain via /usr/bin/security.
The server binds to 127.0.0.1 only and every API call needs a per-run random token.
"""
import base64
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

SECURITY = "/usr/bin/security"
TOKEN = secrets.token_urlsafe(24)


# ---------------------------------------------------------------- keychain ---

def _decode(raw: str):
    """Decode a dump-keychain attribute value: "str", 0xHEX  "str", or <NULL>."""
    raw = raw.strip()
    if raw == "<NULL>":
        return None
    if raw.startswith("0x"):
        hexpart = raw.split()[0][2:]
        try:
            return bytes.fromhex(hexpart).decode("utf-8", "replace").rstrip("\x00")
        except ValueError:
            return raw
    if raw.startswith('"') and raw.endswith('"'):
        return raw[1:-1].encode("latin-1", "replace").decode("unicode_escape", "replace")
    return raw


ATTR_RE = re.compile(r'^\s+(?:"(\w{4})"|0x[0-9A-Fa-f]+)\s*<\w+>=(.*)$')


def list_items():
    out = subprocess.run([SECURITY, "dump-keychain"], capture_output=True, text=True,
                         errors="replace").stdout
    items, cur = [], None
    for line in out.splitlines():
        if line.startswith("keychain:"):
            cur = {"keychain": _decode(line.split(":", 1)[1])}
            continue
        if cur is None:
            continue
        if line.startswith("class:"):
            cur["class"] = _decode(line.split(":", 1)[1])
            if cur["class"] == "genp":
                items.append(cur)
            continue
        m = ATTR_RE.match(line)
        if m and m.group(1):
            key, val = m.group(1), _decode(m.group(2))
            if key in ("svce", "acct", "labl", "icmt", "desc"):
                cur[key] = val
            elif key == "mdat" and val:
                cur["mdat_raw"] = val
                cur["mdat"] = val[:4] + "-" + val[4:6] + "-" + val[6:8]
    result = [{
        "service": i.get("svce") or "",
        "account": i.get("acct") or "",
        "label": i.get("labl") or "",
        "kind": i.get("desc") or "",
        "comment": i.get("icmt") or "",
        "modified": i.get("mdat") or "",
        "mdat_raw": i.get("mdat_raw") or "",
        "keychain": (i.get("keychain") or "").rsplit("/", 1)[-1],
    } for i in items]
    favs = load_favs()
    for r in result:
        r["fav"] = (r["service"], r["account"]) in favs
    result.sort(key=lambda r: (r["service"].lower(), r["account"].lower()))
    return result


def _id_args(service, account):
    args = ["-s", service]
    if account:
        args += ["-a", account]
    return args


def get_secret(service, account):
    r = subprocess.run([SECURITY, "find-generic-password", *_id_args(service, account), "-w"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or "not found / access denied")
    return r.stdout.rstrip("\n")


def _q(s: str) -> str:
    """Quote for `security -i` command parsing."""
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def set_secret(service, account, secret, label="", comment=""):
    for v in (service, account, secret, label, comment):
        if "\n" in v or "\r" in v:
            raise ValueError("values may not contain newlines")
    if not service:
        raise ValueError("service is required")
    # Pass the command over stdin (security -i) so the secret never shows up in `ps`.
    cmd = f"add-generic-password -U -s {_q(service)} -a {_q(account)}"
    if label:
        cmd += f" -l {_q(label)}"
    if comment:
        cmd += f" -j {_q(comment)}"
    cmd += f" -w {_q(secret)}\n"
    r = subprocess.run([SECURITY, "-i"], input=cmd, capture_output=True, text=True)
    if r.returncode != 0 or "error" in (r.stderr + r.stdout).lower():
        raise RuntimeError((r.stderr or r.stdout).strip() or "failed to save")


FAV_FILE = os.path.expanduser("~/Library/Application Support/keyz/favourites.json")


def load_favs():
    try:
        with open(FAV_FILE) as f:
            return {tuple(x) for x in json.load(f)}
    except (OSError, ValueError):
        return set()


def set_fav(service, account, on):
    favs = load_favs()
    (favs.add if on else favs.discard)((service, account))
    os.makedirs(os.path.dirname(FAV_FILE), exist_ok=True)
    with open(FAV_FILE, "w") as f:
        json.dump(sorted(favs), f, indent=1)


def in_menu(item):
    """Shown in the menu bar Copy list: created by keyz, or starred."""
    return item["comment"] == "keyz" or item["fav"]


def delete_item(service, account):
    r = subprocess.run([SECURITY, "delete-generic-password", *_id_args(service, account)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or "delete failed")
    set_fav(service, account, False)


def copy_to_clipboard(text):
    subprocess.run(["/usr/bin/pbcopy"], input=text, text=True, check=True)


# ------------------------------------------------------------------ backup ---
# Encrypted backups of keyz items to iCloud Drive.
# Format: JSON {v, kdf: scrypt params + salt, nonce, ct}, AES-256-GCM.
# The passphrase lives in the keychain (so daily backups run unattended) --
# keep a copy of it somewhere else too, or a backup is useless if this Mac is gone.

BACKUP_DIR = os.path.expanduser("~/Library/Mobile Documents/com~apple~CloudDocs/keyz-backups")
PASS_ID = ("keyz-backup-passphrase", "keyz")   # comment "keyz-internal": never backed up/listed
KEEP_BACKUPS = 30
STATE_FILE = os.path.expanduser("~/Library/Application Support/keyz/backup-state.json")
SCRYPT = {"n": 2 ** 17, "r": 8, "p": 1}


def _derive(passphrase, salt, n, r, p):
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase.encode())


def encrypt(plaintext: bytes, passphrase: str) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, nonce = os.urandom(16), os.urandom(12)
    key = _derive(passphrase, salt, **SCRYPT)
    header = {"v": 1, "kdf": dict(SCRYPT, name="scrypt", salt=base64.b64encode(salt).decode()),
              "cipher": "aes-256-gcm", "nonce": base64.b64encode(nonce).decode()}
    aad = json.dumps(header, sort_keys=True).encode()  # header is authenticated too
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return json.dumps(dict(header, ct=base64.b64encode(ct).decode()), indent=1).encode()


def decrypt(blob: bytes, passphrase: str) -> bytes:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    d = json.loads(blob)
    header = {k: d[k] for k in ("v", "kdf", "cipher", "nonce")}
    k = d["kdf"]
    key = _derive(passphrase, base64.b64decode(k["salt"]), k["n"], k["r"], k["p"])
    try:
        return AESGCM(key).decrypt(base64.b64decode(d["nonce"]), base64.b64decode(d["ct"]),
                                   json.dumps(header, sort_keys=True).encode())
    except InvalidTag:
        raise ValueError("wrong passphrase or corrupted backup") from None


def backup_passphrase():
    try:
        return get_secret(*PASS_ID)
    except RuntimeError:
        return None


def set_backup_passphrase(pw):
    if len(pw) < 12:
        raise ValueError("use at least 12 characters")
    set_secret(*PASS_ID, pw, label="keyz backup passphrase", comment="keyz-internal")


def list_backups():
    if not os.path.isdir(BACKUP_DIR):
        return []
    return sorted(os.path.join(BACKUP_DIR, f) for f in os.listdir(BACKUP_DIR)
                  if f.startswith("keyz-") and f.endswith(".keyzbak"))


def last_backup_time():
    b = list_backups()
    return os.path.getmtime(b[-1]) if b else None


def fingerprint(items):
    """Changes whenever a keyz key is added, edited or deleted (no secrets read)."""
    rows = sorted((i["service"], i["account"], i["label"], i["mdat_raw"])
                  for i in items if i["comment"] == "keyz")
    return hashlib.sha256(json.dumps(rows).encode()).hexdigest()


def _saved_fingerprint():
    try:
        with open(STATE_FILE) as f:
            return json.load(f).get("fingerprint")
    except (OSError, ValueError):
        return None


def needs_backup(items):
    return not list_backups() or fingerprint(items) != _saved_fingerprint()


def backup_now():
    pw = backup_passphrase()
    if not pw:
        raise RuntimeError("backup not set up yet")
    items = [i for i in list_items() if i["comment"] == "keyz"]
    payload = [dict(service=i["service"], account=i["account"], label=i["label"],
                    secret=get_secret(i["service"], i["account"])) for i in items]
    blob = encrypt(json.dumps({"created": time.time(), "items": payload}).encode(), pw)
    os.makedirs(BACKUP_DIR, exist_ok=True)
    path = os.path.join(BACKUP_DIR, time.strftime("keyz-%Y-%m-%d-%H%M%S.keyzbak"))
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(blob)
    os.replace(tmp, path)
    for old in list_backups()[:-KEEP_BACKUPS]:
        os.remove(old)
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    with open(STATE_FILE, "w") as f:
        json.dump({"fingerprint": fingerprint(items)}, f)
    return path, len(payload)


def restore(path, passphrase):
    with open(path, "rb") as f:
        data = json.loads(decrypt(f.read(), passphrase))
    for i in data["items"]:
        set_secret(i["service"], i["account"], i["secret"], i.get("label", ""), "keyz")
    return len(data["items"])


# ------------------------------------------------------------------ server ---

class Handler(BaseHTTPRequestHandler):
    server_version = "keyz"

    def log_message(self, *a):
        pass

    def _host_ok(self):
        port = self.server.server_address[1]
        return self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}")

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, {"error": "bad host"})
        if urlparse(self.path).path == "/":
            return self._send(200, PAGE.encode(), "text/html; charset=utf-8")
        self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._host_ok() or not secrets.compare_digest(
                self.headers.get("X-Keyz-Token", ""), TOKEN):
            return self._send(403, {"error": "forbidden"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n) or b"{}")
            s, a = body.get("service", ""), body.get("account", "")
            path = urlparse(self.path).path
            if path == "/api/list":
                return self._send(200, {"items": list_items()})
            if path == "/api/reveal":
                return self._send(200, {"secret": get_secret(s, a)})
            if path == "/api/copy":
                copy_to_clipboard(get_secret(s, a))
                return self._send(200, {"ok": True})
            if path == "/api/save":
                set_secret(s, a, body.get("secret", ""), body.get("label", ""),
                           body.get("comment", ""))
                return self._send(200, {"ok": True})
            if path == "/api/fav":
                set_fav(s, a, bool(body.get("on")))
                return self._send(200, {"ok": True})
            if path == "/api/delete":
                delete_item(s, a)
                return self._send(200, {"ok": True})
            self._send(404, {"error": "not found"})
        except Exception as e:  # report to UI
            self._send(400, {"error": str(e)})


PAGE = r"""<!doctype html>
<html><head><meta charset="utf-8"><title>keyz</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#f6f6f4;--fg:#1d1d1f;--mut:#6e6e73;--card:#fff;--line:#e3e3e0;--acc:#0a66ff;--bad:#d70015}
@media (prefers-color-scheme:dark){:root{--bg:#161617;--fg:#f2f2f2;--mut:#98989d;--card:#1f1f21;--line:#2f2f32;--acc:#4c8dff;--bad:#ff453a}}
*{box-sizing:border-box}body{margin:0;font:14px/1.4 -apple-system,BlinkMacSystemFont,sans-serif;background:var(--bg);color:var(--fg)}
header{display:flex;gap:10px;align-items:center;padding:14px 20px;border-bottom:1px solid var(--line);position:sticky;top:0;background:var(--bg)}
h1{font-size:17px;margin:0 8px 0 0}input,button{font:inherit}
input{padding:7px 10px;border:1px solid var(--line);border-radius:7px;background:var(--card);color:var(--fg);min-width:0}
#q{flex:1}button{padding:6px 11px;border:1px solid var(--line);border-radius:7px;background:var(--card);color:var(--fg);cursor:pointer}
button:hover{border-color:var(--acc)}button.pri{background:var(--acc);border-color:var(--acc);color:#fff}button.bad{color:var(--bad)}
label.chk{color:var(--mut);display:flex;gap:5px;align-items:center;white-space:nowrap}
main{padding:12px 20px}table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:middle}th{color:var(--mut);font-weight:500;font-size:12px}
td.act{white-space:nowrap;text-align:right}td.act button{padding:3px 8px;font-size:12px}
button.star{border:0;background:none;padding:0 4px;font-size:16px;color:#e8a400}.sec{font-family:ui-monospace,Menlo,monospace;word-break:break-all;font-size:12px}.mut{color:var(--mut)}
dialog{border:1px solid var(--line);border-radius:12px;background:var(--card);color:var(--fg);padding:20px;width:min(460px,92vw)}
dialog::backdrop{background:#0006}dialog label{display:block;margin:10px 0 4px;color:var(--mut);font-size:12px}dialog input{width:100%}
.row{display:flex;gap:8px;justify-content:flex-end;margin-top:16px}
#toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);background:var(--fg);color:var(--bg);padding:8px 14px;border-radius:8px;opacity:0;transition:.2s}
#toast.on{opacity:1}
</style></head><body>
<header><h1>🔑 keyz</h1><input id="q" placeholder="Search service, account, label…" autofocus>
<label class="chk"><input type="checkbox" id="mine"> only menu items (★ + keyz)</label>
<button onclick="load()">↻</button><button class="pri" onclick="edit()">+ New key</button></header>
<main><div id="count" class="mut" style="margin-bottom:8px"></div>
<table><thead><tr><th title="Star to show in the menu bar">★</th><th>Service</th><th>Account</th><th>Value</th><th>Modified</th><th></th></tr></thead><tbody id="rows"></tbody></table></main>
<dialog id="dlg"><form method="dialog" id="f">
<h3 id="dt" style="margin:0">New key</h3>
<label>Service (name)</label><input name="service" required>
<label>Account</label><input name="account" placeholder="e.g. your username / env">
<label>Secret</label><input name="secret" type="password" required autocomplete="off">
<label>Comment</label><input name="comment">
<div class="row"><button value="cancel" formnovalidate>Cancel</button><button class="pri" value="ok">Save</button></div>
</form></dialog>
<div id="toast"></div>
<script>
const TOKEN = new URLSearchParams(location.hash.slice(1)).get('t');
history.replaceState(null,'',location.pathname);
let items=[], shown={};
const $=s=>document.querySelector(s);
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function toast(m){const t=$('#toast');t.textContent=m;t.classList.add('on');clearTimeout(t._h);t._h=setTimeout(()=>t.classList.remove('on'),1800)}
async function api(p,b={}){const r=await fetch('/api/'+p,{method:'POST',headers:{'X-Keyz-Token':TOKEN,'Content-Type':'application/json'},body:JSON.stringify(b)});
 const j=await r.json();if(!r.ok)throw new Error(j.error||r.status);return j}
const key=i=>i.service+'\u0000'+i.account;
async function load(){try{items=(await api('list')).items;shown={};render()}catch(e){toast('Error: '+e.message)}}
function render(){const q=$('#q').value.toLowerCase(),mine=$('#mine').checked;
 const v=items.filter(i=>(!mine||i.fav||i.comment==='keyz')&&(i.service+' '+i.account+' '+i.label).toLowerCase().includes(q));
 $('#count').textContent=v.length+' of '+items.length+' generic passwords';
 $('#rows').innerHTML=v.map((i,n)=>{const k=key(i);return `<tr data-k="${esc(k)}"><td><button data-a="fav" class="star" title="Show in menu bar">${i.fav?'★':'☆'}</button></td><td>${esc(i.service)}${i.label&&i.label!==i.service?`<div class="mut">${esc(i.label)}</div>`:''}</td>
 <td>${esc(i.account)}</td><td class="sec">${k in shown?esc(shown[k]):'<span class="mut">••••••••</span>'}</td><td class="mut">${esc(i.modified)}</td>
 <td class="act"><button data-a="reveal">${k in shown?'Hide':'Reveal'}</button> <button data-a="copy">Copy</button> <button data-a="edit">Edit</button> <button data-a="del" class="bad">Delete</button></td></tr>`}).join('')}
$('#rows').onclick=async e=>{const b=e.target.closest('button');if(!b)return;const k=b.closest('tr').dataset.k;const i=items.find(x=>key(x)===k);
 const id={service:i.service,account:i.account};
 try{if(b.dataset.a==='reveal'){if(k in shown)delete shown[k];else shown[k]=(await api('reveal',id)).secret;render()}
 else if(b.dataset.a==='fav'){await api('fav',{...id,on:!i.fav});i.fav=!i.fav;render();toast(i.fav?'Added to menu bar':'Removed from menu bar')}
 else if(b.dataset.a==='copy'){await api('copy',id);toast('Copied to clipboard')}
 else if(b.dataset.a==='edit'){edit(i)}
 else if(b.dataset.a==='del'){if(confirm(`Delete "${i.service}"${i.account?' / '+i.account:''} from the keychain?`)){await api('delete',id);toast('Deleted');load()}}}
 catch(e){toast('Error: '+e.message)}};
function edit(i){const f=$('#f');f.reset();$('#dt').textContent=i?'Update key':'New key';
 f.service.value=i?.service||'';f.account.value=i?.account||'';f.comment.value=i?i.comment:'keyz';
 f.service.readOnly=f.account.readOnly=!!i;f.secret.placeholder=i?'new value':'';$('#dlg').showModal()}
$('#dlg').onclose=async()=>{if($('#dlg').returnValue!=='ok')return;const f=$('#f');
 try{await api('save',{service:f.service.value,account:f.account.value,secret:f.secret.value,comment:f.comment.value});toast('Saved');load()}catch(e){toast('Error: '+e.message)}};
$('#q').oninput=render;$('#mine').onchange=render;load();
</script></body></html>"""


def run_menubar(url):
    """Menu bar icon: open the manager, copy keyz keys, encrypted iCloud backups."""
    import rumps
    from AppKit import NSBundle, NSOpenPanel, NSURL
    # Hide the Python Dock icon: behave like a menu-bar-only (LSUIElement) app.
    NSBundle.mainBundle().infoDictionary()["LSUIElement"] = "1"

    def flash(sym="✅"):
        app.title = sym
        rumps.Timer(lambda t: (setattr(app, "title", "🔑"), t.stop()), 1.5).start()

    def ask(message, title="keyz", secure=True):
        w = rumps.Window(message, title, ok="OK", cancel="Cancel", secure=secure,
                         dimensions=(320, 24))
        r = w.run()
        return r.text if r.clicked else None

    class KeyzApp(rumps.App):
        def __init__(self):
            super().__init__("keyz", title="🔑", quit_button=None)
            self.backup_error = None
            self.rebuild()

        # ---- backup actions
        def setup_backup(self, _=None):
            first = backup_passphrase() is None
            pw = ask("Choose a backup passphrase (min 12 chars).\n\n"
                     "Save it in a second place too, e.g. on paper or in another password "
                     "manager. You need it to restore if this Mac is lost.")
            if pw is None:
                return
            if ask("Type the passphrase again to confirm.") != pw:
                return rumps.alert("keyz", "Passphrases didn't match. Nothing changed.")
            try:
                set_backup_passphrase(pw)
                self.do_backup()
                if not first:
                    rumps.alert("keyz", "Passphrase changed. New backups use it; older backups "
                                        "still need the old passphrase.")
            except Exception as e:
                rumps.alert("keyz", str(e))
            self.rebuild()

        def do_backup(self, _=None, quiet=False):
            try:
                path, n = backup_now()
                self.backup_error = None
                if not quiet:
                    flash("☁️")
            except Exception as e:
                self.backup_error = str(e)
                if not quiet:
                    rumps.alert("keyz backup failed", str(e))
            self.rebuild()

        def do_restore(self, _=None):
            panel = NSOpenPanel.openPanel()
            panel.setDirectoryURL_(NSURL.fileURLWithPath_(BACKUP_DIR))
            panel.setAllowedFileTypes_(["keyzbak"])
            panel.setTitle_("Choose a keyz backup to restore")
            if panel.runModal() != 1:
                return
            path = panel.URL().path()
            pw = ask(f"Passphrase for {os.path.basename(path)}:")
            if pw is None:
                return
            if rumps.alert("Restore keys?", "Keys in the backup will be added, and any with "
                           "the same service + account will be overwritten.",
                           ok="Restore", cancel="Cancel") != 1:
                return
            try:
                n = restore(path, pw)
                rumps.alert("keyz", f"Restored {n} key(s).")
            except Exception as e:
                rumps.alert("keyz restore failed", str(e))
            self.rebuild()

        # ---- menu
        def rebuild(self, _=None):
            def copier(item):
                def cb(_):
                    try:
                        copy_to_clipboard(get_secret(item["service"], item["account"]))
                        flash()
                    except Exception as e:
                        rumps.alert("keyz", str(e))
                return cb

            mine = [i for i in list_items() if in_menu(i)]
            copy_menu = rumps.MenuItem("Copy key")
            for i in mine:
                title = i["service"] + (f"  —  {i['account']}" if i["account"] else "")
                copy_menu.add(rumps.MenuItem(title, callback=copier(i)))
            if not mine:
                copy_menu.add(rumps.MenuItem("(star keys in Open keyz… to add them here)"))

            bk = rumps.MenuItem("iCloud backup")
            if backup_passphrase() is None:
                bk.add(rumps.MenuItem("Set up encrypted backup…", callback=self.setup_backup))
            else:
                t = last_backup_time()
                status = ("Last: " + time.strftime("%d %b %H:%M", time.localtime(t))) if t else "No backups yet"
                if self.backup_error:
                    status = "⚠️ Last backup failed: " + self.backup_error[:60]
                bk.add(rumps.MenuItem(status))
                bk.add(rumps.MenuItem("Back up now", callback=self.do_backup))
                bk.add(rumps.MenuItem("Show backups in Finder",
                                      callback=lambda _: subprocess.run(["open", BACKUP_DIR])))
                bk.add(rumps.MenuItem("Change passphrase…", callback=self.setup_backup))
            bk.add(rumps.MenuItem("Restore from backup…", callback=self.do_restore))

            self.menu.clear()
            self.menu = [
                rumps.MenuItem("Open keyz…", callback=lambda _: webbrowser.open(url)),
                copy_menu,
                bk,
                rumps.MenuItem("Refresh", callback=self.rebuild),
                None,
                rumps.MenuItem("Quit keyz", callback=lambda _: rumps.quit_application()),
            ]

        @rumps.timer(10)
        def tick(self, _):
            items = list_items()
            if backup_passphrase() is not None and needs_backup(items):
                return self.do_backup(quiet=True)   # backs up + rebuilds the menu
            sig = [(i["service"], i["account"]) for i in items if in_menu(i)]
            if sig != getattr(self, "_sig", None):  # only redraw the menu when it changed
                self._sig = sig
                self.rebuild()

    app = KeyzApp()
    app.run()


def cli_restore(path):
    import getpass
    n = restore(path, getpass.getpass(f"Passphrase for {os.path.basename(path)}: "))
    print(f"Restored {n} key(s) into the login keychain.")


def main():
    if "--restore" in sys.argv:
        return cli_restore(sys.argv[sys.argv.index("--restore") + 1])
    if "--backup" in sys.argv:
        path, n = backup_now()
        return print(f"Backed up {n} key(s) to {path}")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    url = f"http://127.0.0.1:{port}/#t={TOKEN}"
    print(f"keyz running at {url}", flush=True)
    if "--web" in sys.argv:
        webbrowser.open(url)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            print("\nbye")
        return
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    run_menubar(url)


if __name__ == "__main__":
    main()
