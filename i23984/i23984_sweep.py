import socket, json, time, datetime, os, urllib.request, ssl, threading, queue, subprocess, re, sys

TARGET = os.environ.get('TARGET_IP', '4.240.92.88')
KNOWN = {22,80,443,1444,3000,5000,5009,6005,6012,6379,8080,8085}
SINK = os.environ.get('SINK_UUID','')
OUTDIR = 'i23984_out'
os.makedirs(OUTDIR, exist_ok=True)
OUT = {'vantage':'github-actions-ubuntu-latest','intent':'i23984','target':TARGET,
       'checked_at':datetime.datetime.utcnow().isoformat()+'Z','sink':SINK,
       'masscan_open':[], 'connect_open':[], 'control_known':{}, 'unknown_ports':[],
       'fingerprints':{}, 'checkhost':{}, 'errors':[]}
lock = threading.Lock()

def jsave():
    with lock:
        json.dump(OUT, open(OUTDIR+'/sweep_full.json','w'), indent=1, default=str)

def post_sink(d, tag=''):
    if not SINK: return
    try:
        data=json.dumps(d, default=str).encode()
        if len(data) > 900000:
            data=json.dumps({'truncated':True,'tag':tag,'head':json.dumps(d,default=str)[:800000]}).encode()
        req=urllib.request.Request('https://webhook.site/'+SINK, data=data,
            headers={'Content-Type':'application/json','User-Agent':'artex-i23984'})
        urllib.request.urlopen(req, timeout=40).read()
    except Exception as e:
        OUT['errors'].append('sink:'+tag+':'+repr(e))

def tcp_connect(port, timeout):
    t=time.time()
    try:
        s=socket.create_connection((TARGET,port),timeout=timeout); s.close()
        return True, round(time.time()-t,3), None
    except Exception as e:
        return False, round(time.time()-t,3), repr(e)

# ---------------- Phase 1: masscan full-range SYN sweep ----------------
def run_masscan():
    try:
        cmd=['sudo','masscan',TARGET,'-p1-65535','--rate','5000','--retries','1',
             '--wait','4','--open-only','-oJ',OUTDIR+'/masscan.json']
        r=subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        OUT['masscan_meta']={'rc':r.returncode,'stdout_tail':r.stdout[-2000:],'stderr_tail':r.stderr[-2000:]}
        try:
            raw=open(OUTDIR+'/masscan.json').read().strip()
            if raw:
                # masscan JSON may have trailing comma quirks
                raw=raw.rstrip().rstrip(',')
                if not raw.startswith('['): raw='['+raw+']'
                for rec in json.loads(raw):
                    for p in rec.get('ports',[]):
                        if p.get('status')=='open':
                            OUT['masscan_open'].append(int(p['port']))
        except Exception as e:
            OUT['errors'].append('masscan_parse:'+repr(e))
    except Exception as e:
        OUT['errors'].append('masscan:'+repr(e))
    OUT['masscan_open']=sorted(set(OUT['masscan_open']))
    jsave(); post_sink({'phase':'masscan','open':OUT['masscan_open'],'meta':OUT.get('masscan_meta')},'masscan')

# ---------------- Phase 2: full connect sweep ----------------
def connect_sweep():
    q=queue.Queue()
    for p in range(1,65536): q.put(p)
    results={}
    def worker():
        while True:
            try: p=q.get_nowait()
            except Exception: return
            ok,elapsed,err=tcp_connect(p,2.5)
            with lock:
                results[p]={'open':ok,'elapsed':elapsed,'err':err}
            q.task_done()
    threads=[threading.Thread(target=worker) for _ in range(700)]
    for t in threads: t.start()
    done_evt=threading.Event()
    def monitor():
        while not done_evt.is_set():
            time.sleep(25)
            with lock:
                OUT['connect_progress']={'tested':len(results),
                    'open_so_far':sorted(p for p,v in results.items() if v['open'])}
            jsave()
    mon=threading.Thread(target=monitor,daemon=True); mon.start()
    q.join()
    done_evt.set()
    for t in threads: t.join()
    opens=[p for p,v in results.items() if v['open']]
    OUT['connect_open_pass1']=sorted(opens)
    OUT['connect_timeouts']=sum(1 for v in results.values() if (not v['open']) and v['err'] and 'timed out' in v['err'])
    jsave()
    # bounded retry: only masscan-open, known, <1024, and a primitive-port list.
    # full-range pass1 already distinguishes open(connect) vs closed(RST) vs filtered(timeout);
    # retrying all ~65k filtered timeouts would exceed the job budget.
    INTERESTING={21,25,53,110,135,139,143,389,445,465,587,636,993,995,1080,1194,1433,1521,
        1723,2049,2181,2375,2376,2379,2380,3128,3306,3389,4369,5432,5601,5672,5900,5984,
        5985,5986,6380,6443,7001,7002,7199,8000,8001,8008,8009,8081,8082,8083,8084,8086,
        8088,8090,8161,8443,8500,8501,8888,9000,9001,9042,9090,9092,9200,9300,9443,9999,
        10250,10255,11211,15672,27017,27018,28017,50000,50070,61616}
    retry=sorted(set(OUT['masscan_open']) | KNOWN | INTERESTING | {p for p in range(1,1024)
                     if results.get(p,{}).get('err') and 'timed out' in results[p]['err']})
    OUT['retry_ports']=retry
    q2=queue.Queue()
    for p in retry: q2.put(p)
    def worker2():
        while True:
            try: p=q2.get_nowait()
            except Exception: return
            ok,elapsed,err=tcp_connect(p,6.0)
            with lock:
                if ok and p not in opens: opens.append(p)
                results[p]={'open':ok,'elapsed':elapsed,'err':err,'retry':True}
            q2.task_done()
    threads=[threading.Thread(target=worker2) for _ in range(400)]
    for t in threads: t.start()
    q2.join()
    for t in threads: t.join()
    OUT['connect_open']=sorted(set(opens))
    jsave()
    # control: verify known-open set from this vantage
    for p in sorted(KNOWN):
        ok,elapsed,err=tcp_connect(p,8.0)
        OUT['control_known'][str(p)]={'open':ok,'elapsed':elapsed,'err':err}
    jsave(); post_sink({'phase':'connect','open':OUT['connect_open'],
                        'control':OUT['control_known'],
                        'timeouts':OUT.get('connect_timeouts')},'connect')

# ---------------- Phase 3: fingerprint unknown ports ----------------
def recv_some(s, n=8192, t=5.0):
    s.settimeout(t); data=b''
    try:
        while len(data)<n:
            chunk=s.recv(n-len(data))
            if not chunk: break
            data+=chunk
    except Exception:
        pass
    return data

def parse_http(raw):
    try:
        head,_,body=raw.partition(b'\r\n\r\n')
        lines=head.decode('latin1',errors='replace').split('\r\n')
        status=lines[0] if lines else ''
        headers={}
        for l in lines[1:]:
            if ':' in l:
                k,v=l.split(':',1); headers[k.strip().lower()]=v.strip()
        m=re.search(rb'<title[^>]*>(.*?)</title>', body, re.I|re.S)
        title=m.group(1).decode('utf-8',errors='replace')[:200] if m else ''
        return {'status':status,'server':headers.get('server'),'location':headers.get('location'),
                'www_authenticate':headers.get('www-authenticate'),'content_type':headers.get('content-type'),
                'title':title,'body_head':body[:1500].decode('utf-8',errors='replace')}
    except Exception as e:
        return {'parse_err':repr(e),'raw_head':raw[:500].decode('latin1',errors='replace')}

def http_req(port, path='/', tls=False, timeout=8):
    try:
        s=socket.create_connection((TARGET,port),timeout=timeout)
        if tls:
            ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
            s=ctx.wrap_socket(s, server_hostname=TARGET)
        req=('GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: artex-i23984/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n'%(path,TARGET)).encode()
        s.sendall(req)
        raw=recv_some(s, 16384, 6.0)
        s.close()
        return parse_http(raw)
    except Exception as e:
        return {'err':repr(e)}

DOCKER_PATHS=['/_ping','/version','/info','/containers/json?all=1']
PORTAINER_PATHS=['/api/status','/api/endpoints']
CONSUL_PATHS=['/v1/status/leader','/v1/catalog/services','/v1/agent/self']
ETCD_PATHS=['/version','/v2/keys/','/v3/version']
K8S_PATHS=['/api','/apis','/api/v1/namespaces']
GENERIC_PATHS=['/','/health','/status','/server-status','/api/status','/version','/info','/_ping']

def redis_info(port):
    out={}
    try:
        s=socket.create_connection((TARGET,port),timeout=8); f=s.makefile('rwb')
        def cmd(*args):
            parts=[b'*%d\r\n'%len(args)]
            for a in args:
                a=a.encode() if isinstance(a,str) else a
                parts.append(b'$%d\r\n'%len(a)+a+b'\r\n')
            f.write(b''.join(parts)); f.flush()
            return read_reply(f)
        def read_reply(f, depth=0):
            line=f.readline()
            if not line: return None
            t=line[:1]; rest=line[1:].rstrip(b'\r\n')
            if t in (b'+',b'-',b':'): return {t.decode():rest.decode(errors='replace')}
            if t==b'$':
                n=int(rest)
                if n<0: return None
                d=f.read(n); f.read(2); return d.decode(errors='replace')
            if t==b'*':
                n=int(rest)
                if n<0 or depth>3: return None
                return [read_reply(f,depth+1) for _ in range(n)]
            return line.decode(errors='replace')
        out['PING']=cmd('PING')
        info=cmd('INFO')
        if isinstance(info,str):
            out['INFO_selected']=[l for l in info.splitlines() if l.startswith(('redis_version:','os:','redis_mode:','role:','db0:','tcp_port:','config_file:','executable:'))]
        out['CONFIG_GET_dir']=cmd('CONFIG','GET','dir')
        out['DBSIZE']=cmd('DBSIZE')
        f.write(b'*1\r\n$4\r\nQUIT\r\n'); f.flush(); s.close()
    except Exception as e:
        out['err']=repr(e)
    return out

def fingerprint(port):
    fp={'port':port}
    # banner first
    try:
        s=socket.create_connection((TARGET,port),timeout=8)
        b=recv_some(s,2048,4.0); s.close()
        fp['banner']=b[:500].decode('latin1',errors='replace') if b else ''
    except Exception as e:
        fp['banner_err']=repr(e)
    # HTTP and HTTPS root
    fp['http']=http_req(port,'/',False)
    fp['https']=http_req(port,'/',True)
    blob=(str(fp.get('banner'))+' '+str(fp['http'])+' '+str(fp['https'])).lower()
    # classify and run read-only API probes
    probes={}
    if port in (2375,2376) or 'docker' in blob:
        for p in DOCKER_PATHS:
            probes['docker '+p]=http_req(port,p,port==2376)
    if port in (9000,9443,9001) or 'portainer' in blob:
        for p in PORTAINER_PATHS:
            probes['portainer '+p]=http_req(port,p,port in (9443,))
    if port in (8500,8501) or 'consul' in blob:
        for p in CONSUL_PATHS:
            probes['consul '+p]=http_req(port,p,port==8501)
    if port in (2379,2380) or 'etcd' in blob:
        for p in ETCD_PATHS:
            probes['etcd '+p]=http_req(port,p,False)
    if port in (6443,10250) or 'kubernetes' in blob:
        for p in K8S_PATHS:
            probes['k8s '+p]=http_req(port,p,port in (6443,10250))
    if port in (6379,6380) or 'redis' in blob or str(fp.get('banner','')).startswith('+'):
        probes['redis']=redis_info(port)
    if not probes:
        for p in GENERIC_PATHS:
            if p=='/': continue
            probes['generic '+p]=http_req(port,p,False)
    fp['probes']=probes
    return fp

def checkhost(port):
    out={}
    try:
        req=urllib.request.Request('https://check-host.net/check-tcp?host=%s:%d'%(TARGET,port),
            headers={'Accept':'application/json','User-Agent':'artex-i23984'})
        d=json.loads(urllib.request.urlopen(req,timeout=30).read())
        rid=d.get('request_id'); out['request_id']=rid
        time.sleep(20)
        req2=urllib.request.Request('https://check-host.net/check-result/'+rid,
            headers={'Accept':'application/json','User-Agent':'artex-i23984'})
        res=json.loads(urllib.request.urlopen(req2,timeout=30).read())
        summ={'ok':0,'timeout':0,'refused':0,'other':0,'nodes':{}}
        for node,val in res.items():
            st='other'
            try:
                entry=val[0] if isinstance(val,list) else val
                if isinstance(entry,dict):
                    if entry.get('error'):
                        st='timeout' if 'timed out' in str(entry['error']).lower() else 'other'
                    elif entry.get('address'): st='ok'
                elif isinstance(entry,str):
                    st='timeout' if 'timed out' in entry.lower() else ('refused' if 'refused' in entry.lower() else 'other')
            except Exception: st='other'
            summ['nodes'][node]=st
            summ[st]=summ.get(st,0)+1
        out['summary']=summ
    except Exception as e:
        out['err']=repr(e)
    return out

def do_fingerprint():
    unknown=sorted(set(OUT['masscan_open'])|set(OUT['connect_open']))
    OUT['unknown_ports']=[p for p in unknown if p not in KNOWN]
    # also fingerprint any known port that is unexpectedly open beyond control set? no - focus unknown
    for p in OUT['unknown_ports']:
        try:
            OUT['fingerprints'][str(p)]=fingerprint(p)
        except Exception as e:
            OUT['fingerprints'][str(p)]={'err':repr(e)}
        jsave()
        post_sink({'phase':'fingerprint','port':p,'fp':OUT['fingerprints'][str(p)]},'fp%d'%p)
        OUT['checkhost'][str(p)]=checkhost(p)
        jsave()
    post_sink({'phase':'done','unknown_ports':OUT['unknown_ports'],
               'masscan_open':OUT['masscan_open'],'connect_open':OUT['connect_open'],
               'control':OUT['control_known'],
               'checkhost_summary':{k:v.get('summary') for k,v in OUT['checkhost'].items()}},'done')
    jsave()

run_masscan()
connect_sweep()
do_fingerprint()
print(json.dumps({'masscan_open':OUT['masscan_open'],'connect_open':OUT['connect_open'],
                  'control':OUT['control_known'],'unknown_ports':OUT['unknown_ports'],
                  'checkhost':{k:v.get('summary') for k,v in OUT['checkhost'].items()}},indent=1,default=str)[:20000])