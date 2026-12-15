import json, os, socket, urllib.request, urllib.error, ssl
OUTDIR=os.environ.get('OUTDIR','i25279_out2')
OUT={'phase':'candidate_endpoints','checked_at':__import__('datetime').datetime.utcnow().isoformat()+'Z','results':{}}
def load_tok(path):
    try: return json.load(open(path)).get('access_token')
    except: return None
VAULT=load_tok('i25279_out/token_vault.json')
STORAGE=load_tok('i25279_out/token_storage.json')
COG=load_tok(OUTDIR+'/token_cognitive.json')
MGMT=load_tok('i25279_out/token_management.json')
OUT['tokens_present']={'vault':bool(VAULT),'storage':bool(STORAGE),'cognitive':bool(COG),'management':bool(MGMT)}
def get(url,tok):
    try:
        req=urllib.request.Request(url,headers={'Authorization':'Bearer '+tok,'Accept':'application/json','User-Agent':'artex-i25279/2.0'})
        with urllib.request.urlopen(req,timeout=25,context=ssl.create_default_context()) as r:
            b=r.read().decode(errors='replace')
            return {'http':r.status,'body':b[:2500]}
    except urllib.error.HTTPError as e:
        b=e.read().decode(errors='replace')
        return {'http':e.code,'body':b[:2500]}
    except Exception as e:
        return {'err':repr(e)}
def resolves(host):
    try:
        return socket.gethostbyname(host)
    except Exception as e:
        return 'NXDOMAIN/ERR'
names=['infyu','infyulabs','infyuproduction','infyu-production','infyu-prod','infyu-kv','infyulabs-kv','infyulabsprod','infyulabs-prod','dokujs','infyu-dev','infyudev','infyutrack','hrms-v2','hrms','mbrt','infyu-ai','infyuopenai','infyu-openai','infyulabs-openai','infyu-cognitive','infyulabs-cognitive','centralindia-infyu','infyu-centralindia','infyu-storage','infyulabs-storage','infyuprod','infyustorage','infyudevstorage','infyuailabs']
for n in names:
    host=n+'.vault.azure.net'
    r=resolves(host)
    entry={'dns':r}
    if r!='NXDOMAIN/ERR' and VAULT:
        entry['secrets']=get('https://'+host+'/secrets?api-version=7.4',VAULT)
    OUT['results']['vault_'+n]=entry
for n in names:
    host=n+'.blob.core.windows.net'
    r=resolves(host)
    entry={'dns':r}
    if r!='NXDOMAIN/ERR' and STORAGE:
        entry['list']=get('https://'+host+'/?comp=list&include=metadata',STORAGE)
    OUT['results']['storage_'+n]=entry
for n in names:
    for suffix in ['.openai.azure.com','.cognitiveservices.azure.com','.services.ai.azure.com']:
        host=n+suffix
        r=resolves(host)
        if r!='NXDOMAIN/ERR':
            entry={'dns':r}
            tok=COG or MGMT
            if tok:
                entry['probe']=get('https://'+host+'/openai/deployments?api-version=2024-02-01',tok)
                entry['probe_root']=get('https://'+host+'/',tok)
            OUT['results']['ai_'+host]=entry
json.dump(OUT,open(OUTDIR+'/i25279_candidates_full.json','w'),indent=1,default=str)
print(json.dumps({'tokens':OUT['tokens_present'],'hits':{k:v for k,v in OUT['results'].items() if v.get('dns')!='NXDOMAIN/ERR'}},indent=1,default=str)[:30000])