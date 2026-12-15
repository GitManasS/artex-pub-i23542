import json, datetime, os, urllib.request, urllib.error, urllib.parse
TARGET='4.240.92.88'; BASE=f'http://{TARGET}:1444'
ADMIN={'username':'admin','password':'DC3QycXctUQMwphg'}
OUT={'intent':'i23800','phase':'F-evidence-cleanup','checked_at':datetime.datetime.utcnow().isoformat()+'Z','http':{}}
def jsave(d):
    os.makedirs('i23800_out',exist_ok=True); json.dump(d,open('i23800_out/airflow_probe6_full.json','w'),indent=1,default=str)
def http(method,path,body=None,token=None,timeout=90,maxlen=300000):
    url=path if path.startswith('http') else BASE+path
    headers={'User-Agent':'artex-i23800','Accept':'application/json'}; data=None
    if body is not None: data=json.dumps(body).encode(); headers['Content-Type']='application/json'
    if token: headers['Authorization']='Bearer '+token
    req=urllib.request.Request(url,data=data,method=method,headers=headers)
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
    # extract DAG most recent run task instances + logs
    runs=http('GET','/api/v2/dags/extract_api_data_to_local/dagRuns?limit=1&order_by=-start_date',token=token)
    OUT['http']['extract_runs']=runs; jsave(OUT)
    try:
        rr=json.loads(runs['body'])['dag_runs'][0]
        rid=urllib.parse.quote(rr['dag_run_id'],safe='')
        tis=http('GET',f"/api/v2/dags/extract_api_data_to_local/dagRuns/{rid}/taskInstances",token=token)
        OUT['http']['extract_tis']=tis; jsave(OUT)
        for ti in json.loads(tis['body']).get('task_instances',[]):
            task=ti['task_id']; tn=ti['try_number']
            lg=http('GET',f"/api/v2/dags/extract_api_data_to_local/dagRuns/{rid}/taskInstances/{task}/logs/{tn}?full_content=true",token=token)
            OUT['http'].setdefault('extract_logs',{})[task]=lg; jsave(OUT)
    except Exception as e:
        OUT['http']['extract_err']=repr(e); jsave(OUT)
    # cleanup our manual welcome run
    rid='manual__2026-12-15T02:30:00+00:00'; qrid=urllib.parse.quote(rid,safe='')
    OUT['http']['delete_manual_run']=http('DELETE',f'/api/v2/dags/welcome_dag/dagRuns/{qrid}',token=token)
    jsave(OUT)
    OUT['http']['verify_runs']=http('GET','/api/v2/dags/welcome_dag/dagRuns?limit=2&order_by=-start_date',token=token)
    jsave(OUT)
jsave(OUT)
# compact evidence summary: task states + first/last log lines, API response fragments
summary={'checked_at':OUT['checked_at'],'delete_manual_run':OUT['http'].get('delete_manual_run'),
         'verify_runs':OUT['http'].get('verify_runs'),'extract_tis':OUT['http'].get('extract_tis'),
         'extract_logs':{}}
for task,lg in (OUT['http'].get('extract_logs') or {}).items():
    body=lg.get('body','') if isinstance(lg,dict) else ''
    summary['extract_logs'][task]={'status':lg.get('status') if isinstance(lg,dict) else None,
                                   'body_len':lg.get('body_len') if isinstance(lg,dict) else None,
                                   'tail':body[-4000:]}
json.dump(summary,open('i23800_out/probe6_safe.json','w'),indent=1,default=str)
print(json.dumps(summary,indent=1,default=str)[:30000])