import json, datetime, os, urllib.request, urllib.error, urllib.parse
TARGET='4.240.92.88'; BASE=f'http://{TARGET}:1444'
ADMIN={'username':'admin','password':'DC3QycXctUQMwphg'}
OUT={'intent':'i23800','phase':'E-logs','checked_at':datetime.datetime.utcnow().isoformat()+'Z','http':{}}
def jsave(d):
    os.makedirs('i23800_out',exist_ok=True); json.dump(d,open('i23800_out/airflow_probe5_full.json','w'),indent=1,default=str)
def http(method,path,body=None,token=None,timeout=90,maxlen=300000):
    url=path if path.startswith('http') else BASE+path
    headers={'User-Agent':'artex-i23800','Accept':'application/json'}; data=None
    if body is not None: data=json.dumps(body).encode(); headers['Content-Type']='application/json'
    if token: headers['Authorization']='Bearer '+token
    req=urllib.request.Request(url,data=data,method=method,headers=headers); t=datetime.datetime.utcnow()
    try:
        with urllib.request.urlopen(req,timeout=timeout) as r:
            raw=r.read(); return {'status':r.status,'body':raw.decode(errors='replace')[:maxlen],'body_len':len(raw)}
    except urllib.error.HTTPError as e:
        raw=e.read(); return {'status':e.code,'body':raw.decode(errors='replace')[:maxlen],'body_len':len(raw)}
    except Exception as e: return {'error':repr(e)}
tok=http('POST','/auth/token',body=ADMIN); token=None
try: token=json.loads(tok['body'])['access_token']
except Exception as e: OUT['token_err']=repr(e)
if token:
    # welcome run logs
    rid='manual__2026-12-15T02:30:00+00:00'; qrid=urllib.parse.quote(rid,safe='')
    for task in ['print_welcome','print_date','print_random_quote']:
        OUT['http'][f'welcome_log_{task}']=http('GET',f'/api/v2/dags/welcome_dag/dagRuns/{qrid}/taskInstances/{task}/logs/1?full_content=true',token=token)
        jsave(OUT)
    # extract dag runs and task instances
    OUT['http']['extract_runs']=http('GET','/api/v2/dags/extract_api_data_to_local/dagRuns?limit=5&order_by=-start_date',token=token)
    jsave(OUT)
    try:
        runs=json.loads(OUT['http']['extract_runs']['body']).get('dag_runs',[])
        for rr in runs[:2]:
            rid2=urllib.parse.quote(rr['dag_run_id'],safe='')
            tis=http('GET',f"/api/v2/dags/extract_api_data_to_local/dagRuns/{rid2}/taskInstances",token=token)
            OUT['http'].setdefault('extract_tis',{})[rr['dag_run_id']]=tis
            jsave(OUT)
            tij=json.loads(tis['body']).get('task_instances',[])
            for ti in tij:
                task=ti['task_id']
                lg=http('GET',f"/api/v2/dags/extract_api_data_to_local/dagRuns/{rid2}/taskInstances/{task}/logs/{ti['try_number']}?full_content=true",token=token)
                OUT['http'].setdefault('extract_logs',{})[rr['dag_run_id']+'__'+task]=lg
                jsave(OUT)
    except Exception as e:
        OUT['http']['extract_err']=repr(e)
jsave(OUT)
summary={'checked_at':OUT['checked_at'],'welcome_logs':{k:v for k,v in OUT['http'].items() if k.startswith('welcome_log')},
         'extract_runs':OUT['http'].get('extract_runs'),'extract_tis':OUT['http'].get('extract_tis'),
         'extract_logs':OUT['http'].get('extract_logs'),'extract_err':OUT['http'].get('extract_err')}
json.dump(summary,open('i23800_out/probe5_safe.json','w'),indent=1,default=str)
print(json.dumps(summary,indent=1,default=str)[:30000])