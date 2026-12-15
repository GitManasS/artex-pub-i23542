import json, datetime, os, urllib.request, urllib.error, urllib.parse, ssl, re
KEY='@Infyu345bksBJHAS3478'; HOST='data-visualiser.infyulabs.com'; BASE=f'https://{HOST}'
OUT={'intent':'i24071','phase':'B-live-surface-confirm','checked_at':datetime.datetime.utcnow().isoformat()+'Z','probes':{},'direct8085':{}}
ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
def jsave(d):
    os.makedirs('i24071_out',exist_ok=True); json.dump(d,open('i24071_out/probe_b_full.json','w'),indent=1,default=str)
def http(method,url,body=None,headers=None,timeout=30,maxlen=8000):
    h={'User-Agent':'Mozilla/5.0 (artex-i24071)','Accept':'*/*'}
    if headers: h.update(headers)
    data=None
    if body is not None:
        data=json.dumps(body).encode() if isinstance(body,(dict,list)) else body.encode(); h.setdefault('Content-Type','application/json')
    req=urllib.request.Request(url,data=data,method=method,headers=h)
    try:
        with urllib.request.urlopen(req,timeout=timeout,context=ctx) as r:
            raw=r.read(); return {'status':r.status,'headers':{k:v for k,v in r.headers.items()},'body':raw.decode(errors='replace')[:maxlen],'body_len':len(raw)}
    except urllib.error.HTTPError as e:
        raw=e.read(); return {'status':e.code,'headers':{k:v for k,v in e.headers.items()},'body':raw.decode(errors='replace')[:maxlen],'body_len':len(raw)}
    except Exception as e: return {'error':repr(e)}

MARK=re.compile(r'sk-ant[A-Za-z0-9_\-]*|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY-----|client_email|private_key|anthropic|claude|bedrock|gemini|foundry|SECRET_KEY|JWT_SECRET|AWS_[A-Z_]+|MONGO_URI|ML_API|password|token',re.I)
def rec(label,r):
    b=r.get('body') or ''
    hits=sorted(set(m.group(0) for m in MARK.finditer(b)))
    OUT['probes'][label]={'status':r.get('status'),'body_len':r.get('body_len'),'error':r.get('error'),'body_head':b[:600],'interesting':hits[:40]}
    jsave(OUT)

# source-marker + direct backend
rec('GET /api/server (vhost)', http('GET',BASE+'/api/server'))
r=http('GET','http://4.240.92.88:8085/api/server')
OUT['direct8085']['api_server']={'status':r.get('status'),'body':(r.get('body') or '')[:600],'headers':r.get('headers')}; jsave(OUT)
# unauthenticated endpoints from source map
for p in ['/api/testing-data/','/api/machines/','/api/machine-display-settings/','/api/user-machine-assignments/','/api/audit-logs/my-summary','/api/agro-infinity/','/api/commodity/gettype/commodity-types','/api/commodity/commodity-data','/api/milkocheckdatacollection/commodity-data','/api/spectrum/unique-consignments','/api/auth/get-employees','/api/mobile-auth/get-employees','/api/commodity/consignments/details']:
    rec('GET '+p, http('GET',BASE+p))
# protected endpoints: x-secret-key must NOT substitute for JWT (auth wall check)
for p in ['/api/spectrum/get-all-consignments','/api/spectrum/grain-client-consignments','/api/auth/get-employees']:
    rec('GET '+p+' x-secret-key', http('GET',BASE+p,headers={'x-secret-key':KEY}))
    rec('GET '+p+' no-auth', http('GET',BASE+p))
# static key accepted on the known commodity route (control) + sibling ML routes
for p in ['/api/commodity/getMl-Consigmentdata-allscans','/api/commodity/getMl-grainmid-Consigmentdata','/api/spectrum/download/export']:
    rec('POST '+p+' x-secret-key', http('POST',BASE+p,body={'date':'2026-06-30','deviceType':'tpcheck','consignmentId':'x'},headers={'x-secret-key':KEY},maxlen=1200))
# direct backend commodity control (bypass nginx)
r=http('POST','http://4.240.92.88:8085/api/commodity/getMl-Consigmentdata',body={'date':'2026-06-30','deviceType':'tpcheck'},headers={'x-secret-key':KEY},maxlen=500)
OUT['direct8085']['commodity_key']={'status':r.get('status'),'body_len':r.get('body_len'),'body_head':(r.get('body') or '')[:300]}; jsave(OUT)

safe={'checked_at':OUT['checked_at'],'direct8085':OUT['direct8085'],'probes':OUT['probes']}
json.dump(safe,open('i24071_out/probe_b_safe.json','w'),indent=1,default=str)
print(json.dumps(safe,indent=1,default=str)[:45000])