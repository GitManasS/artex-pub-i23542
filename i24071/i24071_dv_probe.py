import json, datetime, os, urllib.request, urllib.error, urllib.parse, ssl, re, socket, base64

KEY='@Infyu345bksBJHAS3478'
HOST='data-visualiser.infyulabs.com'
BASE=f'https://{HOST}'
OUT={'intent':'i24071','phase':'A-surface-map','checked_at':datetime.datetime.utcnow().isoformat()+'Z','http':{},'js':{},'interesting':{},'direct8085':{}}
ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE

def jsave(d):
    os.makedirs('i24071_out',exist_ok=True)
    json.dump(d,open('i24071_out/probe_full.json','w'),indent=1,default=str)

def http(method,url,body=None,headers=None,timeout=30,maxlen=250000):
    h={'User-Agent':'Mozilla/5.0 (artex-i24071)','Accept':'*/*'}
    if headers: h.update(headers)
    data=None
    if body is not None:
        if isinstance(body,(dict,list)): data=json.dumps(body).encode()
        elif isinstance(body,str): data=body.encode()
        else: data=body
        h.setdefault('Content-Type','application/json')
    req=urllib.request.Request(url,data=data,method=method,headers=h)
    try:
        with urllib.request.urlopen(req,timeout=timeout,context=ctx) as r:
            raw=r.read()
            return {'status':r.status,'headers':{k:v for k,v in r.headers.items()},'body':raw.decode(errors='replace')[:maxlen],'body_len':len(raw),'url':r.geturl()}
    except urllib.error.HTTPError as e:
        raw=e.read()
        return {'status':e.code,'headers':{k:v for k,v in e.headers.items()},'body':raw.decode(errors='replace')[:maxlen],'body_len':len(raw),'url':url}
    except Exception as e:
        return {'error':repr(e),'url':url}

def tcp(host,port,timeout=8):
    s=socket.socket(); s.settimeout(timeout)
    try:
        s.connect((host,port)); return {'connect':True}
    except Exception as e: return {'connect':False,'error':repr(e)}
    finally:
        try: s.close()
        except: pass

# 1) frontend
root=http('GET',BASE+'/',timeout=45)
OUT['http']['root']=root; jsave(OUT)
scripts=[]
if isinstance(root,dict) and root.get('body'):
    for m in re.findall(r'<script[^>]+src=["\']([^"\']+)',root['body']):
        scripts.append(urllib.parse.urljoin(BASE+'/',m))
    for m in re.findall(r'<link[^>]+href=["\']([^"\']+)',root['body']):
        if m.endswith('.js') or 'static/js' in m: scripts.append(urllib.parse.urljoin(BASE+'/',m))
OUT['js']['script_urls']=sorted(set(scripts)); jsave(OUT)

# 2) direct 8085 (production backend container per finding 13718)
OUT['direct8085']['tcp']=tcp('4.240.92.88',8085)
OUT['direct8085']['root']=http('GET','http://4.240.92.88:8085/',timeout=15,maxlen=20000)
OUT['direct8085']['api_root']=http('GET','http://4.240.92.88:8085/api/',timeout=15,maxlen=20000)
jsave(OUT)

# 3) known consignment endpoint: with key, and without key (auth behavior)
cons_body={'date':'2026-06-30','deviceType':'tpcheck'}
r_key=http('POST',BASE+'/api/commodity/getMl-Consigmentdata',body=cons_body,headers={'x-secret-key':KEY},timeout=60,maxlen=3000)
r_nokey=http('POST',BASE+'/api/commodity/getMl-Consigmentdata',body=cons_body,timeout=45,maxlen=1500)
OUT['http']['consignment_with_key']=r_key; OUT['http']['consignment_no_key']=r_nokey; jsave(OUT)

# 4) JS bundles: route + secret discovery
INTEREST=re.compile(r'sk-ant|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35}|BEGIN [A-Z ]*PRIVATE KEY|client_email|anthropic|bedrock|azure|gemini|generativelanguage|SECRET_KEY|x-secret-key|api[_-]?key|mongodb(\+srv)?://|JWT_SECRET|AWS_ACCESS|AWS_SECRET|Authorization',re.I)
for u in OUT['js']['script_urls']:
    if not u.endswith('.js') and 'static/js' not in u: continue
    r=http('GET',u,timeout=60,maxlen=4000000)
    rec={'url':u,'status':r.get('status'),'body_len':r.get('body_len'),'error':r.get('error')}
    b=r.get('body') or ''
    if b:
        paths=sorted(set(re.findall(r'["\'`](/api/[A-Za-z0-9_\-\./]+)',b)))
        urls=sorted(set(re.findall(r'https?://[A-Za-z0-9_\-\./:%@?=&]+',b)))
        hits=sorted(set(m.group(0) for m in INTEREST.finditer(b)))
        # small context around each interesting hit
        ctxhits=[]
        for m in list(INTEREST.finditer(b))[:120]:
            s=max(0,m.start()-60); e=min(len(b),m.end()+90)
            ctxhits.append(b[s:e])
        rec['api_paths']=paths[:400]; rec['urls']=urls[:200]; rec['hits']=hits[:120]; rec['hit_context']=ctxhits
        OUT['js'].setdefault('bundles',[]).append(rec)
        # save route list separately
        jsave(OUT)

# 5) targeted config/env/settings probes (small, high-signal list; both vhost and direct 8085)
paths=['/api/health','/api/status','/api/config','/api/env','/api/settings','/api/integrations','/api/info','/api/version','/api/debug','/api/.env','/.env','/env','/config','/server-status','/actuator/env','/api/v1/health','/api/commodity/device-types','/api/commodity/getMl-Consigmentdata']
probes={}
for p in paths:
    r=http('GET',BASE+p,headers={'x-secret-key':KEY},timeout=20,maxlen=6000)
    probes['GET '+p]={'status':r.get('status'),'body_len':r.get('body_len'),'error':r.get('error'),'body':(r.get('body') or '')[:1500]}
    jsave(OUT)
OUT['http']['config_probes_with_key']=probes; jsave(OUT)

# 6) summarize interesting markers from all collected bodies
markers=re.compile(r'sk-ant[A-Za-z0-9_\-]*|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY-----|"client_email"\s*:\s*"[^"]+"|"private_key_id"\s*:\s*"[^"]+"|anthropic|claude|bedrock|gemini|azure|foundry|SECRET_KEY|JWT_SECRET|AWS_[A-Z_]+|mongodb(\+srv)?://[^\s"\']+',re.I)
interesting={}
for label,obj in [('root',OUT['http'].get('root')),('cons_key',OUT['http'].get('consignment_with_key')),('cons_nokey',OUT['http'].get('consignment_no_key')),('8085_root',OUT['direct8085'].get('root')),('8085_api',OUT['direct8085'].get('api_root'))]:
    if isinstance(obj,dict) and obj.get('body'):
        hits=sorted(set(m.group(0) for m in markers.finditer(obj['body'])))
        if hits: interesting[label]=hits
for k,v in (OUT['http'].get('config_probes_with_key') or {}).items():
    if isinstance(v,dict) and v.get('body'):
        hits=sorted(set(m.group(0) for m in markers.finditer(v['body'])))
        if hits: interesting[k]=hits
OUT['interesting']=interesting; jsave(OUT)

safe={'checked_at':OUT['checked_at'],
      'root':{'status':root.get('status'),'body_len':root.get('body_len'),'error':root.get('error'),'headers':root.get('headers')},
      'script_urls':OUT['js'].get('script_urls'),
      'direct8085':{k:({'connect':v.get('connect'),'error':v.get('error')} if k=='tcp' else {'status':v.get('status'),'body_len':v.get('body_len'),'error':v.get('error'),'body':(v.get('body') or '')[:800]}) for k,v in OUT['direct8085'].items()},
      'consignment_with_key':{'status':r_key.get('status'),'body_len':r_key.get('body_len'),'error':r_key.get('error'),'body_head':(r_key.get('body') or '')[:400]},
      'consignment_no_key':{'status':r_nokey.get('status'),'body_len':r_nokey.get('body_len'),'error':r_nokey.get('error'),'body_head':(r_nokey.get('body') or '')[:400]},
      'config_probes':{k:{'status':v.get('status'),'body_len':v.get('body_len'),'body_head':(v.get('body') or '')[:200]} for k,v in probes.items()},
      'js_bundles':[{k:(v if k in ('url','status','body_len','api_paths','hits') else None) for k,v in b.items()} for b in OUT['js'].get('bundles',[])],
      'interesting':interesting}
json.dump(safe,open('i24071_out/probe_safe.json','w'),indent=1,default=str)
print(json.dumps(safe,indent=1,default=str)[:45000])