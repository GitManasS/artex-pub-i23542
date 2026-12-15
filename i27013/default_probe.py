import json, requests, urllib3, re
from pathlib import Path
urllib3.disable_warnings()
OUT=Path('default_out'); OUT.mkdir(exist_ok=True)
R={}
for scheme,host in [('https','unknown.example'),('https','4.240.92.88'),('http','production-mbrt.infyulabs.com')]:
    try:
        r=requests.get(f'{scheme}://4.240.92.88/',headers={'Host':host,'User-Agent':'artex-i27013'},timeout=25,verify=False,allow_redirects=False)
        name=scheme+'_'+host.replace('.','_')
        (OUT/(name+'.html')).write_text(r.text)
        scripts=re.findall(r'<script[^>]+src=["\']([^"\']+)',r.text)
        R[name]={'status':r.status_code,'len':len(r.content),'headers':dict(r.headers),'scripts':scripts,'title':re.findall(r'<title>(.*?)</title>',r.text,re.S)}
        for i,src in enumerate(scripts[:10]):
            if src.startswith('http'): url=src
            else: url=f'{scheme}://4.240.92.88'+('/' + src.lstrip('/'))
            try:
                rr=requests.get(url,headers={'Host':host},timeout=25,verify=False)
                (OUT/(name+f'_asset{i}.js')).write_text(rr.text[:2000000])
                R[name].setdefault('assets',[]).append({'src':src,'status':rr.status_code,'len':len(rr.content),'head':rr.text[:300]})
            except Exception as e: R[name].setdefault('assets',[]).append({'src':src,'err':repr(e)})
    except Exception as e: R[scheme+'_'+host]={'error':repr(e)}
(OUT/'default.json').write_text(json.dumps(R,indent=1))
print(json.dumps(R,indent=1)[:15000])