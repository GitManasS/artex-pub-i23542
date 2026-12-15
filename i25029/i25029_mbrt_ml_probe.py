import json, datetime, os, urllib.request, urllib.error, ssl, socket

TARGET='4.240.92.88'
OUT={'intent':'i25029','phase':'mbrt-ml-api-7000','checked_at':datetime.datetime.utcnow().isoformat()+'Z','probes':{}}
ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
os.makedirs('i25029_out',exist_ok=True)
def jsave():
    json.dump(OUT,open('i25029_out/ml_probe_full.json','w'),indent=1,default=str)
def tcp(port,timeout=12):
    try:
        s=socket.create_connection((TARGET,port),timeout=timeout); s.close(); return True
    except Exception as e:
        return repr(e)
def http(method,url,body=None,timeout=30,maxlen=6000):
    h={'User-Agent':'Mozilla/5.0 (artex-i25029)','Accept':'*/*'}
    data=None
    if body is not None:
        data=json.dumps(body).encode(); h['Content-Type']='application/json'
    req=urllib.request.Request(url,data=data,method=method,headers=h)
    try:
        with urllib.request.urlopen(req,timeout=timeout,context=ctx) as r:
            raw=r.read(); return {'status':r.status,'headers':{k:v for k,v in r.headers.items()},'body':raw.decode(errors='replace')[:maxlen],'body_len':len(raw)}
    except urllib.error.HTTPError as e:
        raw=e.read(); return {'status':e.code,'headers':{k:v for k,v in e.headers.items()},'body':raw.decode(errors='replace')[:maxlen],'body_len':len(raw)}
    except Exception as e:
        return {'error':repr(e)}
def rec(label,r):
    OUT['probes'][label]=r; jsave()

OUT['tcp7000']=tcp(7000); jsave()
B=f'http://{TARGET}:7000'
rec('7000 GET /', http('GET',B+'/'))
rec('7000 GET /health', http('GET',B+'/health'))
rec('7000 GET /mbrt/8min', http('GET',B+'/mbrt/8min'))
rec('7000 POST /mbrt/8min empty', http('POST',B+'/mbrt/8min',body={'experiments':[]}))
rec('7000 POST /mbrt/20min empty', http('POST',B+'/mbrt/20min',body={'experiments':[]}))
# documented frontend server port (6006) parity
OUT['tcp6006']=tcp(6006); jsave()
rec('6006 GET /api/health', http('GET',f'http://{TARGET}:6006/api/health'))
print(json.dumps(OUT,indent=1,default=str)[:30000])
