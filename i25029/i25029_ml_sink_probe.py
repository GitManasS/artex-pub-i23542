import json, datetime, os, urllib.request, urllib.error, ssl
TARGET='4.240.92.88'; B=f'http://{TARGET}:7000'
OUT={'intent':'i25029','phase':'mbrt-ml-sink-check','checked_at':datetime.datetime.utcnow().isoformat()+'Z','probes':{}}
ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
os.makedirs('i25029_out',exist_ok=True)
def jsave(): json.dump(OUT,open('i25029_out/ml_sink_full.json','w'),indent=1,default=str)
def http(method,path,raw=None,ctype=None,timeout=30,maxlen=5000):
    h={'User-Agent':'Mozilla/5.0 (artex-i25029)','Accept':'*/*'}
    data=None
    if raw is not None:
        data=raw if isinstance(raw,bytes) else raw.encode()
        if ctype: h['Content-Type']=ctype
    req=urllib.request.Request(B+path,data=data,method=method,headers=h)
    try:
        with urllib.request.urlopen(req,timeout=timeout,context=ctx) as r:
            b=r.read(); return {'status':r.status,'headers':{k:v for k,v in r.headers.items()},'body':b.decode(errors='replace')[:maxlen],'body_len':len(b)}
    except urllib.error.HTTPError as e:
        b=e.read(); return {'status':e.code,'headers':{k:v for k,v in e.headers.items()},'body':b.decode(errors='replace')[:maxlen],'body_len':len(b)}
    except Exception as e: return {'error':repr(e)}
def rec(label,r): OUT['probes'][label]=r; jsave()
for p in ['/console','/.env','/.env.example','/static/','/api','/api/','/openapi.json','/swagger.json','/mbrt','/mbrt/','/predict','/health','/server','/config','/debug','/admin','/robots.txt','/.git/config']:
    rec('GET '+p, http('GET',p))
# malformed JSON to elicit stack trace / source paths
rec('POST /mbrt/8min malformed-json', http('POST','/mbrt/8min',raw='{"experiments": [bad',ctype='application/json'))
rec('POST /mbrt/8min wrong-shape', http('POST','/mbrt/8min',raw='{"experiments":[{"experiment_id":"x","rgb_data":[[1,2,3]]}]}',ctype='application/json'))
rec('POST /mbrt/20min traversal-ish id', http('POST','/mbrt/20min',raw='{"experiments":[{"experiment_id":"../../../../etc/passwd","rgb_data":[[1,2,3]]}]}',ctype='application/json'))
print(json.dumps(OUT,indent=1,default=str)[:30000])
