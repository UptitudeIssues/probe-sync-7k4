import json, subprocess, time, os, sys, random
def sh(a, t=30):
    try: return subprocess.run(a, capture_output=True, text=True, timeout=t)
    except Exception as e: return None
def curl(item):
    for f in ("body.bin","hdrs.txt"):
        try: open(f,"wb").close()
        except Exception: pass
    method = (item.get("method") or "GET").upper()
    url = item["url"]
    ua = item.get("ua") or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    a = ["curl","-sS","-k","-m",str(item.get("timeout",20)),"-A",ua,"-X",method,"-D","hdrs.txt","-o","body.bin",
         "-w","%{http_code}|%{time_total}|%{size_download}|%{remote_ip}","--max-redirs","0",url]
    for k,v in (item.get("headers") or {}).items():
        a += ["-H","%s: %s" % (k,v)]
    b = item.get("body")
    if b is not None:
        if not isinstance(b, str): b = json.dumps(b, ensure_ascii=False)
        a += ["--data-binary", b]
    r = sh(a, int(item.get("timeout",20))+10)
    try: body = open("body.bin","rb").read()[:8000].decode("utf-8","replace")
    except Exception: body = ""
    try: hdr = open("hdrs.txt","rb").read()[:1200].decode("utf-8","replace")
    except Exception: hdr = ""
    return {"name": item.get("name") or url, "method": method, "url": url,
            "meta": (r.stdout.strip() if r else ""), "err": (r.stderr.strip()[-300:] if r else "timeout"), "body": body, "hdr": hdr}

def siwe(item):
    host = item["host"]; key = item["key"]; out = {"name": item.get("name") or ("siwe_"+host), "type":"siwe", "host": host}
    H = item.get("headers") or {}
    nc = str(random.randint(100000,999999))
    pre = curl({"url":"https://%s/api/ClientAuth/GetClientPresync?nc=%s" % (host,nc), "headers":H, "timeout":15})
    out["presync"] = pre
    try:
        r = json.loads(pre["body"]).get("result") or {}
        om = r.get("originalMessage"); rid = r.get("requestID")
    except Exception as e:
        out["error"] = "presync parse: %s" % e; return out
    if not om:
        out["error"] = "no originalMessage"; return out
    try:
        from eth_account import Account
        from eth_account.messages import encode_defunct
        acct = Account.from_key(key); addr = acct.address
        hs = acct.sign_message(encode_defunct(text=om)).signature.hex()
        if not hs.startswith("0x"): hs = "0x"+hs
    except Exception as e:
        out["error"] = "sign: %s" % e; return out
    out["addr"] = addr; out["requestID"] = rid
    variant = item.get("variant","v1")
    if variant == "v1": body = {"walletAddress":addr,"signature":hs,"message":om,"requestId":rid}
    elif variant == "v2": body = {"walletAddress":addr,"signature":hs,"originalMessage":om,"requestID":rid}
    else: body = {"walletAddress":addr,"signature":hs}
    out["variant"] = variant
    HJ = dict(H); HJ["Content-Type"] = "application/json"
    def sub(v):
        if isinstance(v,str): return v.replace("{ADDR}",addr).replace("{SIG}",hs).replace("{OM}",om).replace("{RID}",str(rid))
        if isinstance(v,dict): return {k:sub(x) for k,x in v.items()}
        if isinstance(v,list): return [sub(x) for x in v]
        return v
    if item.get("bodies"):
        posts = []
        for b in item["bodies"]:
            if b.get("uescape_chars"):
                chars = set(b["uescape_chars"]); ue = ""
                for ch in om:
                    if ch in chars: ue += "\\u%04x" % ord(ch)
                    else: ue += json.dumps(ch)[1:-1]
                rawbody = '{"walletAddress":"%s","signature":"%s","message":"%s","requestId":"%s"}' % (addr, hs, ue, rid)
            elif b.get("uescape"):
                ue = "".join("\\u%04x" % ord(ch) for ch in om)
                rawbody = '{"walletAddress":"%s","signature":"%s","message":"%s","requestId":"%s"}' % (addr, hs, ue, rid)
            elif b.get("raw") is not None:
                rawbody = sub(b.get("raw"))
            else:
                rawbody = json.dumps(sub(b.get("body")))
            r2 = curl({"url":"https://%s/api/ClientAuth/Web3Registration" % host, "method":"POST", "headers":HJ, "body":rawbody, "timeout":15})
            r2["label"] = b.get("name")
            posts.append(r2)
        out["posts"] = posts
    else:
        out["post"] = curl({"url":"https://%s/api/ClientAuth/Web3Registration" % host, "method":"POST", "headers":HJ, "body":json.dumps(body), "timeout":15})
    return out

cmd = {}
try: cmd = json.load(open("cmd.json"))
except Exception as e: cmd = {"_err": str(e)}
items = cmd.get("items") or []
res = []
try:
    ip = subprocess.run(["curl","-sS","-m","10","https://api.ipify.org"], capture_output=True, text=True, timeout=15).stdout.strip()
except Exception: ip = ""
for it in items[:25]:
    if it.get("type") == "siwe":
        try: res.append(siwe(it))
        except Exception as e: res.append({"name": it.get("name"), "err": str(e)})
    else:
        res.append(curl(it))
out = {"id": str(cmd.get("id","")), "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "egress_ip": ip, "results": res}
open("resp.json","w").write(json.dumps(out, ensure_ascii=False, indent=1))
print("wrote resp.json", len(res), "items, egress", ip)
