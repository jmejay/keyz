#!/usr/bin/env python3
"""keyz - a tiny local manager for generic passwords / API keys in the macOS keychain.

Run:  .venv/bin/python keyz.py                 menu bar app (needs rumps + cryptography, see install.sh)
      .venv/bin/python keyz.py --backup        encrypted backup to iCloud Drive now
                                               (the menu bar app also backs up on every change)
      .venv/bin/python keyz.py --restore FILE  restore a .keyzbak backup
      python3 keyz.py --web                     browser-only mode, zero dependencies

Talks to the keychain via /usr/bin/security.
The server binds to 127.0.0.1 only; see the Security section of README.md.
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
SESSION = secrets.token_urlsafe(32)     # per-run API token, handed to the page via a one-time code
MAX_BODY = 1 << 20
CLIPBOARD_CLEAR_SECONDS = 30
AUTH_GRACE_SECONDS = 120                # one approval covers reveal / copy / save of any key this long
KEYS = "keys"                           # shared approval scope for everyday key actions
SESSION_IDLE_SECONDS = 600              # the manager signs itself out after 10 min idle
os.umask(0o077)                         # files keyz writes are private to you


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
                if key == "acct":
                    cur["acct_set"] = val is not None
            elif key == "mdat" and val:
                cur["mdat_raw"] = val
                cur["mdat"] = val[:4] + "-" + val[4:6] + "-" + val[6:8]
    result = [{
        "service": i.get("svce") or "",
        "account": i.get("acct") or "",
        "no_account": not i.get("acct_set", False),   # attribute absent, not just empty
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


def _id_args(service, account, no_account=False):
    # Pass -a (even empty) so lookups match exactly one item. Without it, security
    # returns the first item with that service, whatever its account. Items with no
    # account attribute at all (made by some apps) can't be matched with -a, so they
    # are looked up by service and then checked (see get_secret / delete_item).
    return ["-s", service] if no_account else ["-s", service, "-a", account]


def get_secret(service, account, no_account=False):
    # -g prints `password: "text"` or, for non-ASCII / control chars, `password: 0xHEX ...`.
    # (-w would print hex for those with no way to tell it apart from a literal hex value.)
    r = subprocess.run([SECURITY, "find-generic-password",
                        *_id_args(service, account, no_account), "-g"],
                       capture_output=True, text=True, errors="surrogateescape")
    if r.returncode != 0:
        raise RuntimeError((r.stderr.strip().splitlines() or ["not found / access denied"])[-1])
    if no_account and '"acct"<blob>=<NULL>' not in r.stdout:
        raise RuntimeError("ambiguous item: another key has the same service name")
    line = next((l for l in r.stderr.splitlines() if l.startswith("password:")), None)
    if line is None:
        raise RuntimeError("could not read password")
    val = line[len("password:"):].strip()
    if val.startswith("0x"):
        return bytes.fromhex(val.split()[0][2:]).decode("utf-8", "replace")
    if val.startswith('"') and val.endswith('"') and len(val) >= 2:
        return val[1:-1]
    return ""                                   # `password: ` -> empty value


_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def _validate(service, account, secret, label, comment):
    if not service:
        raise ValueError("service is required")
    for name, v in (("service", service), ("account", account), ("label", label),
                    ("comment", comment)):
        if not isinstance(v, str) or len(v) > 1024 or _CTRL.search(v):
            raise ValueError(f"{name} must be under 1024 chars with no control characters")
    if not isinstance(secret, str) or len(secret) > MAX_CMD_BYTES or re.search(r"[\x00\r\n]", secret):
        raise ValueError("secret must be under about 3 KB with no line breaks or NUL bytes")


def _q(s: str) -> str:
    """Quote for `security -i` command parsing."""
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


# `security -i` reads commands with a fixed-size line buffer (~4 KB). A longer line is
# split and the overflow runs as a *separate command*, so the whole line is capped.
MAX_CMD_BYTES = 3500


def _add_cmd(service, account, secret, label="", comment=""):
    """Build the `security -i` command, refusing anything unsafe. Never writes."""
    _validate(service, account, secret, label, comment)
    cmd = f"add-generic-password -U -s {_q(service)} -a {_q(account)}"
    if label:
        cmd += f" -l {_q(label)}"
    if comment:
        cmd += f" -j {_q(comment)}"
    cmd += f" -w {_q(secret)}\n"
    if len(cmd.encode()) > MAX_CMD_BYTES:
        raise ValueError("too long: keep the secret and names under about 3 KB in total")
    return cmd


def update_no_account(service, secret, comment=""):
    """Change the value of an item that has no account attribute, in place.

    `security add-generic-password -U` can't match these (an empty -a is a different item),
    so use SecItemUpdate. Updating in place keeps the item's access list, so the app that
    made it can still read it without asking.
    """
    _validate(service, "", secret, "", comment)
    import Security as Sec
    from Foundation import NSData
    err, found = Sec.SecItemCopyMatching({
        Sec.kSecClass: Sec.kSecClassGenericPassword, Sec.kSecAttrService: service,
        Sec.kSecMatchLimit: Sec.kSecMatchLimitAll, Sec.kSecReturnAttributes: True,
        Sec.kSecReturnPersistentRef: True}, None)
    if err != 0:
        raise RuntimeError(f"not found / access denied ({err})")
    refs = [f[Sec.kSecValuePersistentRef] for f in found if not f.get(Sec.kSecAttrAccount)]
    if len(refs) != 1:
        raise RuntimeError("ambiguous item: edit it in Keychain Access instead")
    data = secret.encode()
    err = Sec.SecItemUpdate(
        {Sec.kSecClass: Sec.kSecClassGenericPassword, Sec.kSecValuePersistentRef: refs[0]},
        {Sec.kSecValueData: NSData.dataWithBytes_length_(data, len(data)),
         Sec.kSecAttrComment: comment})
    if err != 0:
        raise RuntimeError(f"update failed ({err})")


def set_secret(service, account, secret, label="", comment=""):
    # Passed over stdin (security -i) so the secret never shows up in `ps`.
    cmd = _add_cmd(service, account, secret, label, comment)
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


def is_protected(service, account):
    return (service, account) == PASS_ID


def in_menu(item):
    """Shown in the menu bar Copy list: created by keyz, or starred."""
    return (item["comment"] == "keyz" or item["fav"]) and not is_protected(item["service"], item["account"])


def delete_item(service, account, no_account=False):
    if no_account and sum(i["service"] == service for i in list_items()) != 1:
        raise RuntimeError("ambiguous item: delete it in Keychain Access instead")
    r = subprocess.run([SECURITY, "delete-generic-password",
                        *_id_args(service, account, no_account)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or "delete failed")
    set_fav(service, account, False)


def copy_to_clipboard(text):
    """Copy, mark as concealed/transient so clipboard managers skip it, clear after 30 s."""
    try:
        from AppKit import NSPasteboard, NSPasteboardTypeString
        pb = NSPasteboard.generalPasteboard()
        try:   # macOS 12+: keep it on this Mac (no Universal Clipboard)
            from AppKit import NSPasteboardContentsCurrentHostOnly
            pb.prepareForNewContentsWithOptions_(NSPasteboardContentsCurrentHostOnly)
        except (ImportError, AttributeError):
            pb.clearContents()
        types = [NSPasteboardTypeString, "org.nspasteboard.ConcealedType",
                 "org.nspasteboard.TransientType"]
        pb.declareTypes_owner_(types, None)
        for t in types:
            pb.setString_forType_(text, t)
        stamp = pb.changeCount()

        def clear():
            if pb.changeCount() == stamp:       # only if you haven't copied something else
                pb.clearContents()
    except ImportError:                         # --web mode without PyObjC
        subprocess.run(["/usr/bin/pbcopy"], input=text, text=True, check=True)

        def clear():
            cur = subprocess.run(["/usr/bin/pbpaste"], capture_output=True, text=True).stdout
            if cur == text:
                subprocess.run(["/usr/bin/pbcopy"], input="", text=True)
    t = threading.Timer(CLIPBOARD_CLEAR_SECONDS, clear)
    t.daemon = True
    t.start()


# ------------------------------------------------------------ user presence ---
# Like Keychain Access: showing or copying a secret needs Touch ID or your Mac password.

_auth = {}                                  # scope -> approval expiry
_auth_lock = threading.Lock()
_last_seen = {"t": time.time()}


def require_user(reason, scope=None):
    """Block until the user approves with Touch ID / Mac password, or raise. Fails closed.
    With a scope (KEYS for reveal, copy and save), one approval covers every action in that
    scope for AUTH_GRACE_SECONDS; without one (delete, passphrase, restore), it covers only
    this action."""
    with _auth_lock:                       # one prompt at a time
        if scope is not None and time.time() < _auth.get(scope, 0):
            return
        try:
            from LocalAuthentication import LAContext, LAPolicyDeviceOwnerAuthentication
        except ImportError:
            raise PermissionError("Touch ID / password check unavailable: run ./install.sh")
        ctx = LAContext.alloc().init()
        done, result = threading.Event(), {}

        def reply(ok, _err):               # runs on a framework queue, not the main thread
            result["ok"] = bool(ok)
            done.set()

        ctx.evaluatePolicy_localizedReason_reply_(LAPolicyDeviceOwnerAuthentication,
                                                  reason, reply)
        if not done.wait(180) or not result.get("ok"):
            raise PermissionError("not authorised")
        if scope is not None:
            _auth[scope] = time.time() + AUTH_GRACE_SECONDS


def lock_now():
    """Forget any approval and sign out the manager (screen lock, idle timeout, menu)."""
    global SESSION
    _auth.clear()
    SESSION = secrets.token_urlsafe(32)
    with _codes_lock:
        _codes.clear()


# ------------------------------------------------------------------ backup ---
# Encrypted backups of keyz items to iCloud Drive, using public-key encryption:
#
#   setup:   passphrase --scrypt--> X25519 private key. Only the PUBLIC key (and the
#            scrypt salt) is kept on this Mac. The passphrase is never stored.
#   backup:  fresh ephemeral X25519 key per file -> ECDH with the public key -> HKDF-SHA256
#            -> AES-256-GCM. Needs no secret, so it runs unattended.
#   restore: passphrase -> private key -> decrypt. Only someone with the passphrase can.
#
# v1 files (older keyz: AES-GCM keyed straight from scrypt(passphrase)) still restore.

BACKUP_DIR = os.path.expanduser("~/Library/Mobile Documents/com~apple~CloudDocs/keyz-backups")
PASS_ID = ("keyz-backup-passphrase", "keyz")   # older keyz stored the passphrase here; migrated away
KEY_FILE = os.path.expanduser("~/Library/Application Support/keyz/backup-key.json")
KEEP_BACKUPS = 30
STATE_FILE = os.path.expanduser("~/Library/Application Support/keyz/backup-state.json")
SCRYPT = {"n": 2 ** 17, "r": 8, "p": 1}
_b64e = lambda b: base64.b64encode(b).decode()
_b64d = base64.b64decode


def _derive(passphrase, salt, n, r, p):
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase.encode())


def _kdf_ok(k):
    return (isinstance(k, dict) and k.get("name") == "scrypt"
            and all(isinstance(k.get(x), int) for x in ("n", "r", "p"))
            and 2 ** 14 <= k["n"] <= 2 ** 18 and (k["n"] & (k["n"] - 1)) == 0
            and k["r"] == 8 and 1 <= k["p"] <= 2)          # caps memory at 256 MB


def _private_key(passphrase, kdf):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    seed = _derive(passphrase, _b64d(kdf["salt"]), kdf["n"], kdf["r"], kdf["p"])
    return X25519PrivateKey.from_private_bytes(seed)


def _raw_pub(key):
    from cryptography.hazmat.primitives import serialization as ser
    return key.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)


def _wrap_key(shared, eph_pub, recipient_pub):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=eph_pub + recipient_pub,
                info=b"keyz-backup-v2").derive(shared)


def make_backup_key(passphrase):
    """Derive the key pair from a passphrase. Returns the public info to keep (no secrets)."""
    if len(passphrase) < 12:
        raise ValueError("use at least 12 characters")
    kdf = dict(SCRYPT, name="scrypt", salt=_b64e(os.urandom(16)))
    return {"v": 2, "kdf": kdf, "pub": _b64e(_raw_pub(_private_key(passphrase, kdf).public_key()))}


def save_backup_key(info):
    os.makedirs(os.path.dirname(KEY_FILE), exist_ok=True)
    tmp = KEY_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(info, f)
    os.replace(tmp, KEY_FILE)


def backup_key():
    try:
        with open(KEY_FILE) as f:
            info = json.load(f)
        if info.get("v") == 2 and _kdf_ok(info.get("kdf")) and len(_b64d(info["pub"])) == 32:
            return info
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return None


def backup_configured():
    return backup_key() is not None


def has_legacy_passphrase():
    """Older keyz kept the passphrase in the keychain. Checks without reading it."""
    return subprocess.run([SECURITY, "find-generic-password", *_id_args(*PASS_ID)],
                          capture_output=True).returncode == 0


def migrate_legacy_passphrase():
    """One-time: turn a stored passphrase into a public key. The stored passphrase is only
    deleted later, once the user confirms they have their own copy (menu item)."""
    if has_legacy_passphrase() and not backup_configured():
        save_backup_key(make_backup_key(get_secret(*PASS_ID)))


def encrypt(plaintext: bytes, key_info: dict) -> bytes:
    """Encrypt to the backup public key. No secret needed."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import (X25519PrivateKey,
                                                                  X25519PublicKey)
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    recipient = _b64d(key_info["pub"])
    eph = X25519PrivateKey.generate()
    eph_pub = _raw_pub(eph.public_key())
    key = _wrap_key(eph.exchange(X25519PublicKey.from_public_bytes(recipient)), eph_pub, recipient)
    nonce = os.urandom(12)
    header = {"v": 2, "kdf": key_info["kdf"], "pub": key_info["pub"], "eph": _b64e(eph_pub),
              "cipher": "x25519-hkdf-sha256-aes-256-gcm", "nonce": _b64e(nonce)}
    aad = json.dumps(header, sort_keys=True).encode()          # header is authenticated too
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return json.dumps(dict(header, ct=_b64e(ct)), indent=1).encode()


def decrypt(blob: bytes, passphrase: str) -> bytes:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        d = json.loads(blob)
        v = d["v"]
        fields = {1: ("v", "kdf", "cipher", "nonce"),
                  2: ("v", "kdf", "pub", "eph", "cipher", "nonce")}[v]
        header = {f: d[f] for f in fields}
        ok = _kdf_ok(d["kdf"]) and d["cipher"] == {1: "aes-256-gcm",
                                                   2: "x25519-hkdf-sha256-aes-256-gcm"}[v]
        if v == 2:
            ok = ok and len(_b64d(d["pub"])) == 32 and len(_b64d(d["eph"])) == 32
    except (ValueError, KeyError, TypeError, AttributeError):
        ok = False
    if not ok:
        raise ValueError("not a valid keyz backup file")
    k = d["kdf"]
    if v == 1:
        key = _derive(passphrase, _b64d(k["salt"]), k["n"], k["r"], k["p"])
    else:
        priv = _private_key(passphrase, k)
        recipient = _b64d(d["pub"])
        if not secrets.compare_digest(_raw_pub(priv.public_key()), recipient):
            raise ValueError("wrong passphrase or corrupted backup")
        eph_pub = _b64d(d["eph"])
        key = _wrap_key(priv.exchange(X25519PublicKey.from_public_bytes(eph_pub)), eph_pub,
                        recipient)
    try:
        return AESGCM(key).decrypt(_b64d(d["nonce"]), _b64d(d["ct"]),
                                   json.dumps(header, sort_keys=True).encode())
    except InvalidTag:
        raise ValueError("wrong passphrase or corrupted backup") from None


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
                  for i in items if i["comment"] == "keyz"
                  and not is_protected(i["service"], i["account"]))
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
    key_info = backup_key()
    if key_info is None:
        raise RuntimeError("backup not set up yet")
    items = [i for i in list_items()
             if i["comment"] == "keyz" and not is_protected(i["service"], i["account"])]
    payload = [dict(service=i["service"], account=i["account"], label=i["label"],
                    secret=get_secret(i["service"], i["account"])) for i in items]
    blob = encrypt(json.dumps({"created": time.time(), "items": payload}).encode(), key_info)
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


def load_backup(path, passphrase):
    """Decrypt and fully validate a backup. Returns rows; writes nothing."""
    with open(path, "rb") as f:
        blob = f.read(50 << 20)
    data = json.loads(decrypt(blob, passphrase))
    items = data.get("items") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise ValueError("not a valid keyz backup file")
    clean = []
    for i in items:
        if not isinstance(i, dict):
            raise ValueError("not a valid keyz backup file")
        row = (i.get("service"), i.get("account", ""), i.get("secret"), i.get("label", ""))
        _add_cmd(row[0], row[1], row[2], row[3], "keyz")   # check all before writing any
        if not is_protected(row[0], row[1]):
            clean.append(row)
    return clean


def describe_restore(rows):
    """Plain-text summary of what a restore would add or overwrite (names only)."""
    existing = {(i["service"], i["account"]) for i in list_items()}
    lines = [("overwrite  " if (s, a) in existing else "add        ") + s + (f" / {a}" if a else "")
             for s, a, _, _ in rows]
    more = f"\n… and {len(lines) - 20} more" if len(lines) > 20 else ""
    return "\n".join(lines[:20]) + more


def apply_restore(rows):
    for service, account, secret, label in rows:
        set_secret(service, account, secret, label, "keyz")
    return len(rows)


def restore(path, passphrase):
    return apply_restore(load_backup(path, passphrase))


# ------------------------------------------------------------------ server ---

_codes, _codes_lock = {}, threading.Lock()


def new_launch_url(port):
    """A URL carrying a single-use code (valid 60 s) that the page swaps for the session token.
    Only the spent code ever lands in browser history."""
    code = secrets.token_urlsafe(24)
    with _codes_lock:
        now = time.time()
        for c in [c for c, exp in _codes.items() if exp < now]:
            del _codes[c]
        _codes[code] = now + 60
    return f"http://127.0.0.1:{port}/#c={code}"


def _redeem(code):
    with _codes_lock:
        exp = _codes.pop(code, None) if isinstance(code, str) else None
    return exp is not None and exp >= time.time()


class Handler(BaseHTTPRequestHandler):
    server_version = "keyz"
    sys_version = ""

    def log_message(self, *a):
        pass

    def _origin(self):
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def _host_ok(self):
        # Rejects DNS-rebinding (Host is the attacker's name) and cross-site requests.
        if self.headers.get("Host") != f"127.0.0.1:{self.server.server_address[1]}":
            return False
        origin = self.headers.get("Origin")
        return origin is None or origin == self._origin()

    def _send(self, code, body, ctype="application/json", nonce=None):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        src = f"'nonce-{nonce}'" if nonce else "'none'"
        self.send_header("Content-Security-Policy",
                         f"default-src 'none'; script-src {src}; style-src {src}; "
                         "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, {"error": "forbidden"})
        if urlparse(self.path).path == "/":
            nonce = secrets.token_urlsafe(16)
            return self._send(200, PAGE.replace("__NONCE__", nonce).encode(),
                              "text/html; charset=utf-8", nonce=nonce)
        self._send(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        if (not self._host_ok() or self.headers.get("Content-Type") != "application/json"
                or self.headers.get("X-Keyz") != "1"):
            return self._send(403, {"error": "forbidden"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self._send(400, {"error": "bad request"})
        if not 0 <= n <= MAX_BODY:
            return self._send(413, {"error": "too large"})
        if path == "/api/session":
            try:
                code = json.loads(self.rfile.read(n) or b"{}").get("code")
            except (ValueError, AttributeError):
                code = None
            if _redeem(code):
                _last_seen["t"] = time.time()
                return self._send(200, {"token": SESSION})
            return self._send(403, {"error": "link expired: open keyz from the menu bar again"})
        if not secrets.compare_digest(self.headers.get("X-Keyz-Token", ""), SESSION):
            return self._send(403, {"error": "signed out"})
        if time.time() - _last_seen["t"] > SESSION_IDLE_SECONDS:
            lock_now()
            return self._send(403, {"error": "signed out"})
        _last_seen["t"] = time.time()
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
            if not isinstance(body, dict):
                raise ValueError("bad request")
            s, a = body.get("service", ""), body.get("account", "")
            na = body.get("no_account") is True
            if not isinstance(s, str) or not isinstance(a, str):
                raise ValueError("bad request")
            if path == "/api/list":
                return self._send(200, {"items": list_items()})
            if path == "/api/reveal":
                require_user(f"show the value of {s}", scope=KEYS)
                return self._send(200, {"secret": get_secret(s, a, na)})
            if path == "/api/copy":
                require_user(f"copy the value of {s}", scope=KEYS)
                copy_to_clipboard(get_secret(s, a, na))
                return self._send(200, {"ok": True})
            if path in ("/api/save", "/api/fav", "/api/delete") and is_protected(s, a):
                raise ValueError("the backup passphrase is managed from the menu bar "
                                 "(iCloud backup > Change passphrase)")
            if path == "/api/save" and na:
                _validate(s, "", body.get("secret", ""), "", body.get("comment", ""))
                require_user(f"save {s}", scope=KEYS)
                update_no_account(s, body.get("secret", ""), body.get("comment", ""))
                return self._send(200, {"ok": True})
            if path == "/api/save":
                _add_cmd(s, a, body.get("secret", ""), body.get("label", ""),
                         body.get("comment", ""))           # validate before prompting
                require_user(f"save {s}", scope=KEYS)
                set_secret(s, a, body.get("secret", ""), body.get("label", ""),
                           body.get("comment", ""))
                return self._send(200, {"ok": True})
            if path == "/api/fav":
                set_fav(s, a, bool(body.get("on")))
                return self._send(200, {"ok": True})
            if path == "/api/delete":
                require_user(f"delete {s}")
                delete_item(s, a, na)
                return self._send(200, {"ok": True})
            self._send(404, {"error": "not found"})
        except Exception as e:  # report to UI
            self._send(400, {"error": str(e)})


PAGE = r"""<!doctype html>
<html><head><meta charset="utf-8"><title>keyz</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style nonce="__NONCE__">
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
dialog::backdrop{background:#0006}dialog label{display:block;margin:10px 0 4px;color:var(--mut);font-size:12px}dialog input{width:100%}code{font-family:ui-monospace,Menlo,monospace;font-size:11px}.cmdrow{display:flex;gap:6px;align-items:stretch}.cmdrow button{padding:3px 10px;font-size:12px}.cmd{display:block;flex:1;padding:7px 10px;border:1px solid var(--line);border-radius:7px;word-break:break-all;color:var(--mut);user-select:all}.hint{color:var(--mut);font-size:11px;margin-top:4px}.opt{font-weight:400;opacity:.7}
.row{display:flex;gap:8px;justify-content:flex-end;margin-top:16px}
#toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);background:var(--fg);color:var(--bg);padding:8px 14px;border-radius:8px;opacity:0;transition:.2s}
#toast.on{opacity:1}#count{margin-bottom:8px}#dt{margin:0}
</style></head><body>
<header><h1>🔑 keyz</h1><input id="q" placeholder="Search service, account, label…" autofocus>
<label class="chk"><input type="checkbox" id="mine"> only menu items (★ + keyz)</label>
<button id="reload">↻</button><button class="pri" id="new">+ New key</button></header>
<main><div id="count" class="mut"></div>
<table><thead><tr><th title="Star to show in the menu bar">★</th><th title="Keychain Access: Where / Name. Look up with security -s">Service</th><th title="Keychain Access: Account. Look up with security -a">Account</th><th>Value</th><th>Modified</th><th></th></tr></thead><tbody id="rows"></tbody></table></main>
<dialog id="dlg"><form method="dialog" id="f">
<h3 id="dt">New key</h3>
<label>Service <span class="opt">· Keychain's "Where" and "Name"</span></label><input name="service" required placeholder="e.g. OPENAI_API_KEY or github.com">
<div class="hint">The name you look the secret up by. Scripts read it with <code>security … -s</code>.</div>
<label>Account <span class="opt">· Keychain's "Account" (optional)</span></label><input name="account" placeholder="e.g. work, prod, or your username">
<div class="hint">Keeps several secrets under one service, such as a work key and a personal key. Service and account together identify the key, so saving the same pair again replaces its value.</div>
<label>Secret</label><input name="secret" type="password" required autocomplete="off">
<label>Comment</label><input name="comment">
<label>Read it from a script</label><div class="cmdrow"><code id="cmd" class="cmd"></code><button type="button" id="cmdcopy">Copy</button></div>
<div class="row"><button value="cancel" formnovalidate>Cancel</button><button class="pri" value="ok">Save</button></div>
</form></dialog>
<div id="toast"></div>
<script nonce="__NONCE__">
let TOKEN = sessionStorage.getItem('keyz');   // per-tab, per-origin; never in the URL
const CODE = new URLSearchParams(location.hash.slice(1)).get('c');
history.replaceState(null,'',location.pathname);
let items=[], shown={}, view=[];
const $=s=>document.querySelector(s);
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const shq=s=>/^[A-Za-z0-9_.@%+=:,\/-]+$/.test(s)?s:"'"+s.replace(/'/g,"'\\''")+"'";
function showCmd(){const f=$('#f');$('#cmd').textContent='security find-generic-password -s '+shq(f.service.value||'SERVICE')+(editing?.no_account?'':' -a '+shq(f.account.value))+' -w'}
function toast(m){const t=$('#toast');t.textContent=m;t.classList.add('on');clearTimeout(t._h);t._h=setTimeout(()=>t.classList.remove('on'),1800)}
async function api(p,b={}){const r=await fetch('/api/'+p,{method:'POST',headers:{'X-Keyz':'1','X-Keyz-Token':TOKEN||'','Content-Type':'application/json'},body:JSON.stringify(b)});
 const j=await r.json();if(r.status===403&&p!=='session')signedOut();if(!r.ok)throw new Error(j.error||r.status);return j}
function signedOut(){TOKEN=null;sessionStorage.removeItem('keyz');items=[];shown={};render();
 $('#count').textContent='Signed out. Open keyz from the 🔑 menu bar icon to continue.'}
const key=i=>i.service+'\u0000'+i.account+'\u0000'+i.no_account;
async function load(){try{items=(await api('list')).items;shown={};render()}catch(e){toast('Error: '+e.message)}}
function render(){const q=$('#q').value.toLowerCase(),mine=$('#mine').checked;
 const v=items.filter(i=>(!mine||i.fav||i.comment==='keyz')&&(i.service+' '+i.account+' '+i.label).toLowerCase().includes(q));
 $('#count').textContent=v.length+' of '+items.length+' generic passwords';
 view=v;$('#rows').innerHTML=v.map((i,n)=>{const k=key(i);return `<tr data-n="${n}"><td><button data-a="fav" class="star" title="Show in menu bar">${i.fav?'★':'☆'}</button></td><td>${esc(i.service)}${i.label&&i.label!==i.service?`<div class="mut">${esc(i.label)}</div>`:''}</td>
 <td>${esc(i.account)}</td><td class="sec">${k in shown?esc(shown[k]):'<span class="mut">••••••••</span>'}</td><td class="mut">${esc(i.modified)}</td>
 <td class="act"><button data-a="reveal">${k in shown?'Hide':'Reveal'}</button> <button data-a="copy">Copy</button> <button data-a="edit">Edit</button> <button data-a="del" class="bad">Delete</button></td></tr>`}).join('')}
$('#rows').onclick=async e=>{const b=e.target.closest('button');if(!b)return;const i=view[+b.closest('tr').dataset.n];if(!i)return;const k=key(i);
 const id={service:i.service,account:i.account,no_account:i.no_account};
 try{if(b.dataset.a==='reveal'){if(k in shown)delete shown[k];else{shown[k]=(await api('reveal',id)).secret;setTimeout(()=>{delete shown[k];render()},30000)}render()}
 else if(b.dataset.a==='fav'){await api('fav',{...id,on:!i.fav});i.fav=!i.fav;render();toast(i.fav?'Added to menu bar':'Removed from menu bar')}
 else if(b.dataset.a==='copy'){await api('copy',id);toast('Copied to clipboard')}
 else if(b.dataset.a==='edit')edit(i)
 else if(b.dataset.a==='del'){if(confirm(`Delete "${i.service}"${i.account?' / '+i.account:''} from the keychain?`)){await api('delete',id);toast('Deleted');load()}}}
 catch(e){toast('Error: '+e.message)}};
let editing=null;
function edit(i){editing=i||null;const f=$('#f');f.reset();$('#dt').textContent=i?'Update key':'New key';
 f.service.value=i?.service||'';f.account.value=i?.account||'';f.comment.value=i?i.comment:'keyz';
 f.service.readOnly=f.account.readOnly=!!i;showCmd();f.secret.placeholder=i?'new value':'';f.account.placeholder=i?.no_account?'(none: this item has no account)':'e.g. work, prod, or your username';$('#dlg').showModal()}
$('#f').addEventListener('input',showCmd);
$('#cmdcopy').onclick=async()=>{const t=$('#cmd').textContent;
 try{await navigator.clipboard.writeText(t)}catch{const r=document.createRange();r.selectNodeContents($('#cmd'));const sel=getSelection();sel.removeAllRanges();sel.addRange(r);document.execCommand('copy');sel.removeAllRanges()}
 const b=$('#cmdcopy');b.textContent='Copied';clearTimeout(b._h);b._h=setTimeout(()=>b.textContent='Copy',1500)};
$('#dlg').onclose=async()=>{if($('#dlg').returnValue!=='ok')return;const f=$('#f');
 try{await api('save',{service:f.service.value,account:f.account.value,no_account:editing?.no_account===true,secret:f.secret.value,comment:f.comment.value});toast('Saved');load()}catch(e){toast('Error: '+e.message)}};
$('#q').oninput=render;$('#mine').onchange=render;$('#reload').onclick=load;$('#new').onclick=()=>edit();
(async()=>{if(CODE){try{TOKEN=(await api('session',{code:CODE})).token;sessionStorage.setItem('keyz',TOKEN)}catch(e){}}
 if(!TOKEN){$('#count').textContent='Open keyz from the 🔑 menu bar icon to sign in.';return}load()})();
</script></body></html>"""


def make_window_support(port):
    """Native window (WKWebView) for the manager: no browser, no extensions, nothing on disk."""
    import objc
    from AppKit import (NSAlert, NSApp, NSBackingStoreBuffered, NSMakeRect, NSMenu,
                        NSMenuItem, NSWindow)
    from Foundation import NSObject, NSURL, NSURLRequest
    from WebKit import WKWebView, WKWebViewConfiguration, WKWebsiteDataStore

    origin = f"http://127.0.0.1:{port}"

    class Delegate(NSObject):
        # JS confirm()/alert() need native dialogs in WKWebView.
        def webView_runJavaScriptConfirmPanelWithMessage_initiatedByFrame_completionHandler_(
                self, _wv, message, _frame, handler):
            a = NSAlert.alloc().init()
            a.setMessageText_(message)
            a.addButtonWithTitle_("OK")
            a.addButtonWithTitle_("Cancel")
            handler(a.runModal() == 1000)

        def webView_runJavaScriptAlertPanelWithMessage_initiatedByFrame_completionHandler_(
                self, _wv, message, _frame, handler):
            a = NSAlert.alloc().init()
            a.setMessageText_(message)
            a.runModal()
            handler()

        # Only ever show keyz's own page; refuse to navigate anywhere else.
        def webView_decidePolicyForNavigationAction_decisionHandler_(self, _wv, action, handler):
            url = action.request().URL().absoluteString() or ""
            handler(1 if url.startswith(origin + "/") or url == "about:blank" else 0)

        def windowWillClose_(self, _note):
            state["view"].loadHTMLString_baseURL_("", None)   # drop the page from memory

    state = {"window": None, "view": None, "delegate": Delegate.alloc().init()}

    # LSUIElement apps have no menu bar menus, so ⌘C/⌘V/⌘A wouldn't work in the form.
    main = NSMenu.alloc().init()
    edit_item = NSMenuItem.alloc().init()
    edit = NSMenu.alloc().initWithTitle_("Edit")
    for title, sel, key in [("Undo", "undo:", "z"), ("Cut", "cut:", "x"), ("Copy", "copy:", "c"),
                            ("Paste", "paste:", "v"), ("Select All", "selectAll:", "a"),
                            ("Close Window", "performClose:", "w")]:
        edit.addItemWithTitle_action_keyEquivalent_(title, sel, key)
    edit_item.setSubmenu_(edit)
    main.addItem_(edit_item)
    NSApp.setMainMenu_(main)

    def open_window():
        close_window()
        cfg = WKWebViewConfiguration.alloc().init()
        cfg.setWebsiteDataStore_(WKWebsiteDataStore.nonPersistentDataStore())
        view = WKWebView.alloc().initWithFrame_configuration_(NSMakeRect(0, 0, 980, 640), cfg)
        view.setUIDelegate_(state["delegate"])
        view.setNavigationDelegate_(state["delegate"])
        win = NSWindow.alloc().initWithContentRect_styleMask_backing_defer_(
            NSMakeRect(0, 0, 980, 640), 1 | 2 | 4 | 8, NSBackingStoreBuffered, False)
        win.setTitle_("keyz")
        win.setReleasedWhenClosed_(False)
        win.setContentView_(view)
        win.setDelegate_(state["delegate"])
        win.center()
        state["window"], state["view"] = win, view
        view.loadRequest_(NSURLRequest.requestWithURL_(NSURL.URLWithString_(new_launch_url(port))))
        NSApp.activateIgnoringOtherApps_(True)
        win.makeKeyAndOrderFront_(None)

    def close_window():
        if state["window"] is not None:
            state["window"].close()
            state["window"] = state["view"] = None

    return open_window, close_window


def run_menubar(port):
    """Menu bar icon: open the manager, copy keyz keys, encrypted iCloud backups."""
    import rumps
    from AppKit import NSBundle, NSOpenPanel, NSURL
    from AppKit import NSApplication
    from Foundation import NSDistributedNotificationCenter, NSObject
    # Hide the Python Dock icon: behave like a menu-bar-only (LSUIElement) app.
    NSBundle.mainBundle().infoDictionary()["LSUIElement"] = "1"
    NSApplication.sharedApplication()
    open_window, close_window = make_window_support(port)

    def lock(_=None):
        lock_now()
        close_window()

    class LockWatcher(NSObject):
        def screenLocked_(self, _note):
            lock()

    watcher = LockWatcher.alloc().init()
    NSDistributedNotificationCenter.defaultCenter().addObserver_selector_name_object_(
        watcher, "screenLocked:", "com.apple.screenIsLocked", None)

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
            try:
                migrate_legacy_passphrase()
            except Exception as e:
                self.backup_error = f"couldn't upgrade backup key: {e}"
            self.rebuild()

        # ---- backup actions
        def setup_backup(self, _=None):
            try:
                require_user("set the keyz backup passphrase")
            except PermissionError:
                return
            first = not backup_configured()
            pw = ask("Choose a backup passphrase (min 12 chars).\n\n"
                     "keyz does NOT store it, on this Mac or anywhere else. Write it down or "
                     "keep it in another password manager: without it, backups can't be "
                     "restored.")
            if pw is None:
                return
            if ask("Type the passphrase again to confirm.") != pw:
                return rumps.alert("keyz", "Passphrases didn't match. Nothing changed.")
            try:
                save_backup_key(make_backup_key(pw))
                if has_legacy_passphrase():
                    delete_item(*PASS_ID)
                self.do_backup()
                if not first:
                    rumps.alert("keyz", "Passphrase changed. New backups use it; older backups "
                                        "still need the old passphrase.")
            except Exception as e:
                rumps.alert("keyz", str(e))
            self.rebuild()

        def finish_upgrade(self, _=None):
            try:
                require_user("show your backup passphrase")
                pw = get_secret(*PASS_ID)
            except PermissionError:
                return
            except Exception as e:
                return rumps.alert("keyz", str(e))
            r = rumps.alert("Save your backup passphrase",
                            f"{pw}\n\nkeyz will stop storing this on your Mac, so someone at "
                            "your Mac can't use it to open your iCloud backups. You'll need it "
                            "to restore. Write it down or keep it in another password manager "
                            "before you continue.",
                            ok="I've saved it: remove it from this Mac", cancel="Not yet")
            del pw
            if r == 1:
                try:
                    delete_item(*PASS_ID)
                    rumps.alert("keyz", "Done. Backups carry on automatically.")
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
            try:
                require_user("restore keys from a backup")
            except PermissionError:
                return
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
            try:
                rows = load_backup(path, pw)
            except Exception as e:
                return rumps.alert("keyz restore failed", str(e))
            if not rows:
                return rumps.alert("keyz", "That backup has no keys in it.")
            if rumps.alert("Restore these keys?", describe_restore(rows),
                           ok="Restore", cancel="Cancel") != 1:
                return
            try:
                n = apply_restore(rows)
                rumps.alert("keyz", f"Restored {n} key(s).")
            except Exception as e:
                rumps.alert("keyz restore failed", str(e))
            self.rebuild()

        # ---- menu
        def rebuild(self, _=None):
            def copier(item):
                def cb(_):
                    try:
                        require_user(f"copy the value of {item['service']}", scope=KEYS)
                        copy_to_clipboard(get_secret(item["service"], item["account"],
                                                     item["no_account"]))
                        flash()
                    except PermissionError:
                        pass                                # cancelled Touch ID: no alert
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
            if has_legacy_passphrase():
                bk.add(rumps.MenuItem("⚠️ Finish backup upgrade…", callback=self.finish_upgrade))
            if not backup_configured():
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
                rumps.MenuItem("Open keyz…", callback=lambda _: open_window()),
                copy_menu,
                bk,
                rumps.MenuItem("Refresh", callback=self.rebuild),
                rumps.MenuItem("Lock now", callback=lock),
                None,
                rumps.MenuItem("Quit keyz", callback=lambda _: rumps.quit_application()),
            ]

        @rumps.timer(10)
        def tick(self, _):
            items = list_items()
            if backup_configured() and needs_backup(items):
                return self.do_backup(quiet=True)   # backs up + rebuilds the menu
            sig = [(i["service"], i["account"]) for i in items if in_menu(i)]
            if sig != getattr(self, "_sig", None):  # only redraw the menu when it changed
                self._sig = sig
                self.rebuild()

    app = KeyzApp()
    app.run()


def cli_restore(path):
    import getpass
    rows = load_backup(path, getpass.getpass(f"Passphrase for {os.path.basename(path)}: "))
    print(describe_restore(rows))
    if input("Restore these keys? [y/N] ").strip().lower() != "y":
        return print("Nothing changed.")
    print(f"Restored {apply_restore(rows)} key(s) into the login keychain.")


def main():
    if "--restore" in sys.argv:
        return cli_restore(sys.argv[sys.argv.index("--restore") + 1])
    if "--backup" in sys.argv:
        path, n = backup_now()
        return print(f"Backed up {n} key(s) to {path}")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    print(f"keyz running on 127.0.0.1:{port}", flush=True)   # no token in logs
    if "--web" in sys.argv:
        webbrowser.open(new_launch_url(port))
        print("Link expired? Restart keyz (Ctrl+C, then run again).")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            print("\nbye")
        return
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    run_menubar(port)


if __name__ == "__main__":
    main()
