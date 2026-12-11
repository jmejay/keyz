"""keyz security test suite.

Run from the repo root:  .venv/bin/python tests/security_test.py . "$(mktemp -d)"

It creates temporary keychain items named keyz-SECTEST / keyz-TEST-passphrase and deletes
them at the end, puts a dummy value on the clipboard, and runs a local test server.
Your real keys are not read or changed, apart from backup tests, which encrypt any keys
you created in keyz into the temporary folder you pass.
Touch ID is simulated (approved / denied), so no prompts appear.
"""
import sys, os, json, time, threading, http.client, base64, subprocess
sys.path.insert(0, sys.argv[1]); import keyz
SP=sys.argv[2]; fails=[]
def check(name, cond):
    print(("PASS " if cond else "FAIL ")+name); cond or fails.append(name)
keyz.BACKUP_DIR=SP+"/bk"; keyz.STATE_FILE=SP+"/state.json"; keyz.FAV_FILE=SP+"/fav.json"
keyz.PASS_ID=("keyz-TEST-passphrase","keyz")
S="keyz-SECTEST"
print("== keychain")
cases=["a'b","$HOME","a b\tc","#x","-w","\\","\\\"","\"","ü€😀","6120620963","x\" -w \"pwned","`id`",""," lead","trail ","é"*500]
bad=[c for c in cases if (keyz.set_secret(S,"acct",c,comment="keyz"), keyz.get_secret(S,"acct"))[1]!=c]
check(f"secret round-trip ({len(cases)} tricky values) {bad}", not bad)
keyz.set_secret(S,"zzz","SECOND",comment="keyz"); keyz.set_secret(S,"","EMPTY",comment="keyz")
check("empty account returns its own item", keyz.get_secret(S,"")=="EMPTY")
keyz.delete_item(S,""); check("deleting empty-account item leaves the other", keyz.get_secret(S,"zzz")=="SECOND")
keyz.delete_item(S,"zzz")
for v in ["a\x00b","a\nb","a\rb"]:
    try: keyz.set_secret(S,"acct",v); check(f"reject secret {v!r}",False)
    except ValueError: check(f"reject secret {v!r}",True)
for v in ["a\tb","a\x1bb"]:
    try: keyz.set_secret(S+v,"acct","x"); check(f"reject service {v!r}",False)
    except ValueError: check(f"reject service {v!r}",True)
import subprocess as sp
before=sp.run(["/usr/bin/security","list-keychains"],capture_output=True,text=True).stdout
payload="a"*4090+" list-keychains -s /tmp/pwned.keychain"
try: keyz.set_secret(S,"acct",payload,comment="keyz"); check("4 KB injection attempt refused",False)
except ValueError: check("4 KB injection attempt refused",True)
check("...and keychain list untouched", sp.run(["/usr/bin/security","list-keychains"],capture_output=True,text=True).stdout==before)
keyz.set_secret(S,"acct","b"*3000,comment="keyz"); check("3,000-char secret stored intact", keyz.get_secret(S,"acct")=="b"*3000)
print("== backups (public-key)")
keyz.KEY_FILE=SP+"/key.json"
PW="correct horse battery"
keyz.save_backup_key(keyz.make_backup_key(PW))
kf=open(keyz.KEY_FILE).read()
check("key file holds no passphrase", PW not in kf and "priv" not in kf)
check("key file private (600)", oct(os.stat(keyz.KEY_FILE).st_mode & 0o777)=="0o600")
keyz.set_secret(S,"acct","v1",comment="keyz")
keyz.set_secret(*keyz.PASS_ID, "legacy pass phrase", comment="keyz-internal")   # simulate old setup
path,n=keyz.backup_now(); blob=open(path,"rb").read()
inside=[(i["service"],i["account"]) for i in json.loads(keyz.decrypt(blob,PW))["items"]]
check("backup decrypts with passphrase", (S,"acct") in inside)
check("old stored passphrase never backed up", keyz.PASS_ID not in inside)
check("backup has no readable names or values", b"v1" not in blob and S.encode() not in blob)
check("backup file private (600)", oct(os.stat(path).st_mode & 0o777)=="0o600")
b2=keyz.encrypt(b"same", keyz.backup_key()); b3=keyz.encrypt(b"same", keyz.backup_key())
check("fresh ephemeral key + nonce per file", json.loads(b2)["eph"]!=json.loads(b3)["eph"] and json.loads(b2)["nonce"]!=json.loads(b3)["nonce"])
def rej(name, data, pw=PW):
    open(SP+"/t.keyzbak","wb").write(data)
    try: keyz.restore(SP+"/t.keyzbak", pw); check(name, False)
    except ValueError: check(name, True)
rej("wrong passphrase rejected", blob, "nope nope nope")
for field,val in [("n",2**30),("n",2**20),("n",2**10),("r",16),("p",64),("n",3*2**15)]:
    e=json.loads(blob); e["kdf"][field]=val; rej(f"tampered kdf {field}={val} rejected", json.dumps(e).encode())
other=keyz.encrypt(b"x", keyz.make_backup_key("another passphrase!!"))
for f in ["eph","pub","nonce"]:
    e=json.loads(blob); e[f]=json.loads(other)[f]; rej(f"swapped {f} rejected", json.dumps(e).encode())
e=json.loads(blob); e["cipher"]="none"; rej("cipher swap rejected", json.dumps(e).encode())
e=json.loads(blob); ct=bytearray(base64.b64decode(e["ct"])); ct[0]^=1; e["ct"]=base64.b64encode(ct).decode(); rej("flipped ciphertext bit rejected", json.dumps(e).encode())
rej("garbage file rejected", b"\x00\xffnot json")
# legacy v1 file (old format) still restores
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
salt,nonce=os.urandom(16),os.urandom(12)
h={"v":1,"kdf":dict(keyz.SCRYPT,name="scrypt",salt=base64.b64encode(salt).decode()),"cipher":"aes-256-gcm","nonce":base64.b64encode(nonce).decode()}
ct=AESGCM(keyz._derive(PW,salt,**keyz.SCRYPT)).encrypt(nonce,json.dumps({"items":[{"service":S,"account":"acct","secret":"from-v1"}]}).encode(),json.dumps(h,sort_keys=True).encode())
open(SP+"/v1.keyzbak","w").write(json.dumps(dict(h,ct=base64.b64encode(ct).decode())))
keyz.restore(SP+"/v1.keyzbak",PW); check("old-format (v1) backup still restores", keyz.get_secret(S,"acct")=="from-v1")
evil=keyz.encrypt(json.dumps({"items":[{"service":keyz.PASS_ID[0],"account":keyz.PASS_ID[1],"secret":"hijacked"},{"service":S,"account":"acct","secret":"ok"}]}).encode(),keyz.backup_key())
open(SP+"/e.keyzbak","wb").write(evil); keyz.restore(SP+"/e.keyzbak",PW)
check("restore can't overwrite the old passphrase item", keyz.get_secret(*keyz.PASS_ID)=="legacy pass phrase")
evil=keyz.encrypt(json.dumps({"items":[{"service":S,"account":"acct","secret":"fine"},{"service":S,"account":"b","secret":"bad\nline"}]}).encode(),keyz.backup_key())
rej("one invalid item aborts the whole restore", evil)
check("...and nothing was written", keyz.get_secret(S,"acct")=="ok")
evil=keyz.encrypt(json.dumps({"items":[{"service":S,"account":"acct","secret":"a"*4090+" delete-keychain x"}]}).encode(),keyz.backup_key())
rej("crafted backup with over-long entry rejected", evil)
desc=keyz.describe_restore(keyz.load_backup(SP+"/e.keyzbak",PW))
check("restore preview lists names, never values", "overwrite" in desc and S in desc and "ok" not in desc.replace(S,""))
print("== migration from stored passphrase")
os.remove(keyz.KEY_FILE)
keyz.migrate_legacy_passphrase()
check("migration creates public key from stored passphrase", keyz.backup_configured())
check("migration keeps stored passphrase until you confirm", keyz.has_legacy_passphrase())
path,_=keyz.backup_now()
check("post-migration backup opens with the same passphrase", (S,"acct") in [(i["service"],i["account"]) for i in json.loads(keyz.decrypt(open(path,"rb").read(),"legacy pass phrase"))["items"]])
print("== web server")
srv=keyz.ThreadingHTTPServer(("127.0.0.1",0),keyz.Handler); port=srv.server_address[1]
threading.Thread(target=srv.serve_forever,daemon=True).start()
def req(method,path,body=None,headers=None):
    c=http.client.HTTPConnection("127.0.0.1",port); h={"Host":f"127.0.0.1:{port}"}; h.update(headers or {})
    c.request(method,path,body=json.dumps(body) if body is not None else None,headers=h); r=c.getresponse(); return r.status, r.read(), dict(r.getheaders())
J={"Content-Type":"application/json","X-Keyz":"1"}
st,b,h=req("GET","/")
check("CSP uses a nonce, no unsafe-inline", "nonce-" in h["Content-Security-Policy"] and "unsafe" not in h["Content-Security-Policy"])
import re as _re
check("page has no inline handlers/styles", not _re.search(rb'\son\w+="|\sstyle="', b))
check("row buttons use index, no NUL in attributes", b'data-n="' in b and b'data-k=' not in b)
check("no Python version in Server header", "Python" not in h.get("Server",""))
check("DNS-rebinding Host rejected", req("GET","/",headers={"Host":"evil.com"})[0]==403)
check("cross-origin POST rejected", req("POST","/api/session",{"code":"x"},{**J,"Origin":"http://evil.com"})[0]==403)
check("form-style POST rejected", req("POST","/api/list",{}, {"X-Keyz":"1","Content-Type":"text/plain"})[0]==403)
check("POST without X-Keyz header rejected", req("POST","/api/list",{}, {"Content-Type":"application/json"})[0]==403)
check("API without token rejected", req("POST","/api/list",{},J)[0]==403)
check("wrong token rejected", req("POST","/api/list",{},{**J,"X-Keyz-Token":"x"*43})[0]==403)
check("made-up code rejected", req("POST","/api/session",{"code":"nope"},J)[0]==403)
check("oversized body rejected", req("POST","/api/list",None,{**J,"Content-Length":str(10**9)})[0]==413)
url=keyz.new_launch_url(port); code=url.split("#c=")[1]
check("launch URL carries no session token", keyz.SESSION not in url)
st,b,_=req("POST","/api/session",{"code":code},J); tok=json.loads(b).get("token")
check("launch code redeems", st==200 and tok==keyz.SESSION)
check("launch code is single-use", req("POST","/api/session",{"code":code},J)[0]==403)
keyz._codes["old"]=time.time()-1
check("expired launch code rejected", req("POST","/api/session",{"code":"old"},J)[0]==403)
T={**J,"X-Keyz-Token":tok}
check("signed-in list works", req("POST","/api/list",{},T)[0]==200)
check("non-object body rejected", req("POST","/api/list",[1],T)[0]==400)
for ep in ["save","delete","fav"]:
    check(f"API can't {ep} the old passphrase item", req("POST","/api/"+ep,{"service":"keyz-TEST-passphrase","account":"keyz","secret":"x"},T)[0]==400)
check("old passphrase item still intact", keyz.get_secret(*keyz.PASS_ID)=="legacy pass phrase")
print("== Touch ID gate (simulated)")
real=keyz.require_user
def deny(reason, scope=None): raise PermissionError("not authorised")
keyz.require_user=deny
st,b,_=req("POST","/api/reveal",{"service":S,"account":"acct"},T)
check("reveal refused when Touch ID denied", st==400 and b"ok" not in b)
check("copy refused when Touch ID denied", req("POST","/api/copy",{"service":S,"account":"acct"},T)[0]==400)
asked=[]; keyz.require_user=lambda r, scope=None: asked.append(r)
st,b,_=req("POST","/api/reveal",{"service":S,"account":"acct"},T)
check("reveal works after approval, and asked first", st==200 and json.loads(b)["secret"]=="ok" and asked)
asked.clear(); req("POST","/api/save",{"service":S,"account":"acct","secret":"new"},T)
check("save asks for Touch ID", any("save" in a for a in asked))
keyz.require_user=deny
check("save refused when Touch ID denied", req("POST","/api/save",{"service":S,"account":"acct","secret":"x"},T)[0]==400 and keyz.get_secret(S,"acct")=="new")
check("delete refused when Touch ID denied", req("POST","/api/delete",{"service":S,"account":"acct"},T)[0]==400 and keyz.get_secret(S,"acct")=="new")
keyz.require_user=real
keyz._auth[keyz.KEYS]=time.time()+60
check("grace covers reveal / copy / save of any key", real("x",scope=keyz.KEYS) is None)
import unittest.mock as um
with um.patch.dict(sys.modules, {"LocalAuthentication": None}):
    keyz._auth[keyz.KEYS]=time.time()-1
    try: real("x",scope=keyz.KEYS); check("grace expires",False)
    except PermissionError: check("grace expires",True)
    keyz._auth[keyz.KEYS]=time.time()+60
    try: real("x"); check("unscoped actions always prompt",False)
    except PermissionError: check("unscoped actions always prompt",True)
print("== sign-out")
keyz.lock_now()
check("lock clears approval", keyz._auth=={})
check("lock signs out the page", req("POST","/api/list",{},T)[0]==403)
url=keyz.new_launch_url(port); tok=json.loads(req("POST","/api/session",{"code":url.split('#c=')[1]},J)[1])["token"]; T={**J,"X-Keyz-Token":tok}
check("random request doesn't sign you out", req("POST","/api/list",{},J)[0]==403 and req("POST","/api/list",{},T)[0]==200)
keyz._last_seen["t"]=time.time()-keyz.SESSION_IDLE_SECONDS-1
check("idle 10 min signs out", req("POST","/api/list",{},T)[0]==403)
srv.shutdown()
print("== clipboard & files")
keyz.CLIPBOARD_CLEAR_SECONDS=1; keyz.copy_to_clipboard("clip-secret")
check("clipboard set", subprocess.run(["pbpaste"],capture_output=True,text=True).stdout=="clip-secret")
time.sleep(1.5); check("clipboard auto-cleared", subprocess.run(["pbpaste"],capture_output=True,text=True).stdout=="")
keyz.set_fav("a","b",True); check("favourites file private (600)", oct(os.stat(keyz.FAV_FILE).st_mode&0o777)=="0o600")
print("== item with no account")
import Security as Sec
from Foundation import NSData
NA="keyz-SECTEST-noacct"
Sec.SecItemAdd({Sec.kSecClass:Sec.kSecClassGenericPassword,Sec.kSecAttrService:NA,Sec.kSecValueData:NSData.dataWithBytes_length_(b"old",3)},None)
na_item=[i for i in keyz.list_items() if i["service"]==NA]
check("no-account item listed as no_account", len(na_item)==1 and na_item[0]["no_account"])
keyz.update_no_account(NA,"new value","keyz")
na_item=[i for i in keyz.list_items() if i["service"]==NA]
check("no-account item updated in place", len(na_item)==1 and na_item[0]["no_account"]
      and keyz.get_secret(NA,"",True)=="new value" and na_item[0]["comment"]=="keyz")
try: keyz.update_no_account(NA,"x\ny"); check("no-account update refuses line breaks", False)
except ValueError: check("no-account update refuses line breaks", True)
keyz.delete_item(NA,"",True)
check("no-account test item removed", not any(i["service"]==NA for i in keyz.list_items()))
keyz.delete_item(S,"acct"); keyz.delete_item(*keyz.PASS_ID)
print("\nFAILURES:",fails or "none")
