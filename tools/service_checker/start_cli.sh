#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

CFG_ARG="-c targets.example.json"
if [[ -f "targets.json" ]]; then
  CFG_ARG="-c targets.json"
elif [[ -f "targets.csv" ]]; then
  CFG_ARG="-c targets.csv"
fi

python3 service_checker.py ${CFG_ARG} --save-dir reports "$@"
