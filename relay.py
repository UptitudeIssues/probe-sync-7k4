import json, subprocess, time, os, sys
def sh(a, t=30):
    try: return subprocess.run(a, capture_output=True, text=True, timeout=t)
    except Exception as e: return None
cmd = {}
try: cmd = json.load(open("cmd.json"))
except Exception as e: cmd = {"_err": str(e)}
items = cmd.get("items") or []
res = []
try:
    ip = subprocess.run(["curl","-sS","-m","10","https://api.ipify.org"], capture_output=True, text=True, timeout=15).stdout.strip()
except Exception: ip = ""
for it in items[:25]:
    for f in ("body.bin","hdrs.txt"):
        try: open(f,"wb").close()
        except Exception: pass
    method = (it.get("method") or "GET").upper()
    url = it["url"]
    ua = it.get("ua") or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    a = ["curl","-sS","-k","-m",str(it.get("timeout",20)),"-A",ua,"-X",method,"-D","hdrs.txt","-o","body.bin",
         "-w","%{http_code}|%{time_total}|%{size_download}|%{remote_ip}","--max-redirs","0",url]
    for k,v in (it.get("headers") or {}).items():
        a += ["-H","%s: %s" % (k,v)]
    b = it.get("body")
    if b is not None:
        if not isinstance(b, str): b = json.dumps(b, ensure_ascii=False)
        a += ["--data-binary", b]
    r = sh(a, int(it.get("timeout",20))+10)
    try: body = open("body.bin","rb").read()[:8000].decode("utf-8","replace")
    except Exception: body = ""
    try: hdr = open("hdrs.txt","rb").read()[:1200].decode("utf-8","replace")
    except Exception: hdr = ""
    res.append({"name": it.get("name") or url, "method": method, "url": url,
                "meta": (r.stdout.strip() if r else ""), "err": (r.stderr.strip()[-300:] if r else "timeout"), "body": body, "hdr": hdr})
out = {"id": str(cmd.get("id","")), "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "egress_ip": ip, "results": res}
open("resp.json","w").write(json.dumps(out, ensure_ascii=False, indent=1))
print("wrote resp.json", len(res), "items, egress", ip)
