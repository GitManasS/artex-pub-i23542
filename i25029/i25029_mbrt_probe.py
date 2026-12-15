import json, datetime, os, urllib.request, urllib.error, urllib.parse, ssl, re, socket

TARGET='4.240.92.88'
OUT={'intent':'i25029','phase':'mbrt-production-source-parity','checked_at':datetime.datetime.utcnow().isoformat()+'Z','probes':{},'notes':[]}
ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
os.makedirs('i25029_out',exist_ok=True)

def jsave():
    json.dump(OUT,open('i25029_out/probe_full.json','w'),indent=1,default=str)

def http(method,url,body=None,headers=None,timeout=30,maxlen=12000):
    h={'User-Agent':'Mozilla/5.0 (artex-i25029)','Accept':'*/*'}
    if headers: h.update(headers)
    data=None
    if body is not None:
        data=json.dumps(body).encode() if isinstance(body,(dict,list)) else body.encode()
        h.setdefault('Content-Type','application/json')
    req=urllib.request.Request(url,data=data,method=method,headers=h)
    try:
        with urllib.request.urlopen(req,timeout=timeout,context=ctx) as r:
            raw=r.read(); return {'status':r.status,'headers':{k:v for k,v in r.headers.items()},'body':raw.decode(errors='replace')[:maxlen],'body_len':len(raw)}
    except urllib.error.HTTPError as e:
        raw=e.read(); return {'status':e.code,'headers':{k:v for k,v in e.headers.items()},'body':raw.decode(errors='replace')[:maxlen],'body_len':len(raw)}
    except Exception as e:
        return {'error':repr(e)}

SECRET_RE=re.compile(r'sk-ant[A-Za-z0-9_\-]{5,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY-----|client_email|private_key|anthropic|claude|bedrock|gemini|foundry|SECRET_KEY|JWT_SECRET|AWS_[A-Z_]+|MONGO_URI|MONGODB_URI|password|token|multer|uploads/',re.I)

def rec(label,r,keep=2000):
    b=r.get('body') or ''
    OUT['probes'][label]={'status':r.get('status'),'body_len':r.get('body_len'),'error':r.get('error'),
                         'headers':r.get('headers'),'body_head':b[:keep],
                         'interesting':sorted(set(m.group(0) for m in SECRET_RE.finditer(b)))[:40]}
    jsave()

B6005=f'http://{TARGET}:6005'
B443=f'https://{TARGET}'

# --- MBRT Express API :6005 (source route table parity) ---
rec('6005 GET /api/health', http('GET',B6005+'/api/health'))
rec('6005 GET /api/range-config/dark', http('GET',B6005+'/api/range-config/dark'))
rec('6005 GET /api/range-config/bright', http('GET',B6005+'/api/range-config/bright'))
rec('6005 GET /api/experiments/machines?limit=2', http('GET',B6005+'/api/experiments/machines?limit=2'))
rec('6005 GET /api/experiments?limit=1', http('GET',B6005+'/api/experiments?limit=1'))
rec('6005 GET /api/experiments/by-ids?ids=nonexistent', http('GET',B6005+'/api/experiments/by-ids?ids=000000000000000000000000'))
rec('6005 GET /does-not-exist (404 shape)', http('GET',B6005+'/does-not-exist'))
rec('6005 POST /api/experiments/seed (OPTIONS only, no write)', http('OPTIONS',B6005+'/api/experiments'))
# common unauth file/env exposures on the Express port
for p in ['/.env','/.env.example','/server.js','/package.json','/routes/experiments.js','/config/db.js','/uploads/','/static/','/api/experiments/seed']:
    rec('6005 GET '+p, http('GET',B6005+p))

# --- MBRT WebApp :443 (frontend server.js proxy/static) ---
rec('443 GET /api/health', http('GET',B443+'/api/health'))
rec('443 GET /api/range-config/dark', http('GET',B443+'/api/range-config/dark'))
rec('443 GET /api/experiments/machines?limit=2', http('GET',B443+'/api/experiments/machines?limit=2'))
for p in ['/.env','/.env.example','/server.js','/package.json','/vite.config.js','/.git/config','/api/experiments/seed','/%2e%2e/.env','/api/..%2f..%2f..%2f..%2fetc%2fpasswd','/..%2f..%2f..%2fetc%2fpasswd','/static/js/main.js']:
    rec('443 GET '+p, http('GET',B443+p))

print(json.dumps(OUT,indent=1,default=str)[:50000])