#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

CFG_ARG="-c targets.example.json"
if [[ -f "targets.json" ]]; then
  CFG_ARG="-c targets.json"
elif [[ -f "targets.csv" ]]; then
  CFG_ARG="-c targets.csv"
fi

echo "啟動本機離線 Web 巡檢儀表板 (http://127.0.0.1:8088)..."
exec python3 service_checker.py ${CFG_ARG} --web --host 127.0.0.1 --port 8088 --open "$@"
