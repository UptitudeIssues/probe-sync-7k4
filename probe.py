import subprocess, json, time
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
T=[
 ("egress_ip","https://api.ipify.org",[]),
 ("ctl_k8s_healthz","https://2450ba8271f1b76503f30a35b6e70fbc.gr7.eu-west-1.eks.amazonaws.com/healthz",[]),
 ("ctl_api_swapuz","https://api.swapuz.com/",[]),
 ("dep_swagger","https://api.deposit.swapuz.com/swagger/v1/swagger.json",[]),
 ("dep_root","https://api.deposit.swapuz.com/",[]),
 ("dep_health","https://api.deposit.swapuz.com/health",[]),
 ("mirror_root","https://api.mirror.swapuz.com/",[]),
 ("thorchain_root","https://api.thorchain.swapuz.com/",[]),
 ("xmrs_root","https://api.xmrs.deposit.swapuz.com/",[]),
 ("dep_80_host","http://api.deposit.swapuz.com/",["--resolve","api.deposit.swapuz.com:80:37.27.66.249"]),
 ("app54_https","https://54.220.21.200/",["-k"]),
 ("app54_host","https://api.swapuz.com/",["--resolve","api.swapuz.com:443:54.220.21.200","-k"]),
]
out=[]
for name,url,extra in T:
    a=["curl","-sS","-m","20","-k","-A",UA,"-H","Accept: application/json, text/plain, */*","-D","hdrs.txt","-o","body.bin","-w","%{http_code}|%{time_total}|%{size_download}|%{remote_ip}|%{errormsg}",url]+extra
    t0=time.time()
    r=subprocess.run(a,capture_output=True,text=True)
    try: body=open("body.bin","rb").read()[:400].decode("utf-8","replace")
    except Exception: body=""
    try: hdr=open("hdrs.txt","rb").read()[:600].decode("utf-8","replace")
    except Exception: hdr=""
    out.append({"name":name,"url":url,"meta":r.stdout.strip(),"err":r.stderr.strip()[:200],"secs":round(time.time()-t0,2),"body":body,"hdr":hdr})
print(json.dumps(out,ensure_ascii=False,indent=1))
