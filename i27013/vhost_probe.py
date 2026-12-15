import json, requests, urllib3
from pathlib import Path
urllib3.disable_warnings()
OUT=__import__('pathlib').Path('vhost_out'); OUT.mkdir(exist_ok=True)
R={}
hosts=['4.240.92.88','data-visualiser.infyulabs.com','www.data-visualiser.infyulabs.com','mbrt.infyulabs.com','MBRT.infyulabs.com','tpcheck.infyulabs.com','hrms-v2.infyulabs.com','api.infyulabs.com','localhost','nginx-ui','jenkins','airflow','skilink-api.skidos.com']
for scheme in ['http','https']:
    for h in hosts:
        try:
            r=requests.get(f'{scheme}://4.240.92.88/',headers={'Host':h,'User-Agent':'artex-i27013-vhost'},timeout=20,verify=False,allow_redirects=False)
            R[f'{scheme} Host={h}']={'status':r.status_code,'server':r.headers.get('Server'),'location':r.headers.get('Location'),'len':len(r.content),'head':r.text[:200]}
        except Exception as e:
            R[f'{scheme} Host={h}']={'error':repr(e)}
(OUT/'vhost.json').write_text(json.dumps(R,indent=1))
print(json.dumps(R,indent=1)[:20000])