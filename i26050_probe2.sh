#!/bin/bash
set +e
OUT=i26050_probe2.txt
{
  echo "date: $(date -u +%FT%TZ)"
  for P in /api/knowledge/status /api/knowledge/ingest /api/knowledge /api/chat /api/ask; do
    echo "=== OPTIONS $P ==="
    curl -sS -i --connect-timeout 8 --max-time 15 -X OPTIONS "http://4.240.92.88:6018$P"
    echo
  done
  echo '=== GET /api/knowledge/status ==='
  curl -sS -i --connect-timeout 8 --max-time 20 http://4.240.92.88:6018/api/knowledge/status
  echo
  echo '=== POST /api/ask non-empty question (bounded timeout) ==='
  curl -sS -i --connect-timeout 8 --max-time 45 -X POST -H 'Content-Type: application/json' --data '{"question":"What does the loaded documentation say?"}' http://4.240.92.88:6018/api/ask
  echo
  echo '=== POST /api/chat non-empty message (bounded timeout) ==='
  curl -sS -i --connect-timeout 8 --max-time 45 -X POST -H 'Content-Type: application/json' --data '{"message":"ping"}' http://4.240.92.88:6018/api/chat
  echo
} 2>&1 | tee "$OUT"
