import json, time, datetime, os, urllib.request, urllib.error, urllib.parse, base64, hashlib
from itsdangerous import URLSafeSerializer

TARGET='4.240.92.88'; BASE=f'http://{TARGET}:1444'
ADMIN={'username':'admin','password':'DC3QycXctUQMwphg'}
API_SECRET='oQmVbs848ilIXeJ/IhXe2w=='
OUT={'intent':'i23800','phase':'D-config-and-trigger','checked_at':datetime.datetime.utcnow().isoformat()+'Z','http':{},'trigger':{},'parse':{}}

def jsave(d):
    os.makedirs('i23800_out',exist_ok=True)
    json.dump(d,open('i23800_out/airflow_probe4_full.json','w'),indent=1,default=str)

def http(method,path,body=None,token=None,timeout=90,maxlen=200000):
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

tok=http('POST','/auth/token',body=ADMIN); token=None
try: token=json.loads(tok['body'])['access_token']
except Exception as e: OUT['token_err']=repr(e)
jsave(OUT)

if token:
    # config probes
    for section,option in [
        ('core','test_connection'),('core','dags_folder'),('core','executor'),('core','load_examples'),
        ('logging','base_log_folder'),('logging','log_filename_template'),('logging','dag_processor_manager_log_location'),
        ('scheduler','allowed_run_id_pattern'),('api','secret_key'),('api','expose_config'),
        ('dag_processor','dag_bundle_config_list'),('core','dag_bundle_config_list'),
        ('core','dags_are_paused_at_creation'),('logging','remote_logging'),('logging','remote_base_log_folder'),
        ('logging','delete_local_logs'),('core','dag_file_processor_timeout'),('scheduler','dag_dir_list_interval')]:
        key=f'{section}/{option}'
        OUT['http'][key]=http('GET',f'/api/v2/config/section/{section}/option/{option}',token=token)
        jsave(OUT)
    # forged tokens
    s=URLSafeSerializer(API_SECRET)
    for name,payload in [
        ('existing',{'bundle_name':'dags-folder','relative_fileloc':'fetchdata.py'}),
        ('traversal_data',{'bundle_name':'dags-folder','relative_fileloc':'../data/tpcheck_consignments.csv'}),
        ('traversal_abs',{'bundle_name':'dags-folder','relative_fileloc':'../../../../etc/passwd'}),
        ('other_bundle',{'bundle_name':'dags-folder','relative_fileloc':'welcome_dag.py'}),
    ]:
        ft=s.dumps(payload)
        r=http('PUT',f'/api/v2/parseDagFile/{urllib.parse.quote(ft,safe="")}',token=token)
        OUT['parse'][name]={'token':ft,'response':r}
        jsave(OUT)
    # trigger welcome_dag with custom run_id (valid pattern, harmless) to test execution + run_id control
    run_id='manual__2026-12-15T02:30:00+00:00'
    body={'dag_run_id':run_id,'logical_date':'2026-12-15T02:30:00Z','conf':{'artex':'i23800'}}}
    OUT['trigger']['welcome']=http('POST','/api/v2/dags/welcome_dag/dagRuns',body=body,token=token)
    jsave(OUT)
    # try a traversal-shaped run_id (may be rejected)
    bad='manual__2026-12-15T02:31:00+00:00/../../../../tmp/artex'
    OUT['trigger']['traversal_runid']=http('POST','/api/v2/dags/welcome_dag/dagRuns',body={'dag_run_id':bad,'logical_date':'2026-12-15T02:31:00Z','conf':{}},token=token)
    jsave(OUT)
    # poll runs and task instances
    time.sleep(8)
    OUT['trigger']['runs']=http('GET','/api/v2/dags/welcome_dag/dagRuns?limit=10&order_by=-start_date',token=token)
    jsave(OUT)
    try:
        runs=json.loads(OUT['trigger']['runs']['body']).get('dag_runs',[])
        for rr in runs[:3]:
            rid=urllib.parse.quote(rr['dag_run_id'],safe='')
            OUT['trigger'].setdefault('tis',{})[rr['dag_run_id']]=http('GET',f'/api/v2/dags/welcome_dag/dagRuns/{rid}/taskInstances',token=token)
            jsave(OUT)
    except Exception as e:
        OUT['trigger']['tis_err']=repr(e)
jsave(OUT)
summary={'checked_at':OUT['checked_at'],'config':{k:{'status':v.get('status'),'body':v.get('body')} for k,v in OUT['http'].items()},
         'parse':{k:{'response_status':v['response'].get('status'),'response_body':v['response'].get('body')} for k,v in OUT['parse'].items()},
         'trigger':OUT['trigger']}
json.dump(summary,open('i23800_out/probe4_safe.json','w'),indent=1,default=str)
print(json.dumps(summary,indent=1,default=str)[:30000])