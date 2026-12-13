#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
lab="${SOC_ADAPTER_DIR:?provide the trusted SOC adapter directory}"
out="${1:?supply a fresh directory outside the source tree}"
mkdir -m 700 "$out"
for source in wazuh zabbix; do
    front=front.py
    if [[ "$source" == wazuh ]]; then front=alerts-front.py; fi
    dst="$out/$source"
    mkdir -p "$dst/backend" "$dst/front"
    cp server.py soc_feed.py "$lab/common/gateway_auth.py" "$dst/backend/"
    sed "/^ENV PORT=/a ENV SOC_SOURCE=$source" Dockerfile > "$dst/backend/Dockerfile"
    cp soc_feed.py "$dst/front/"
    grep -q '^SOC_ONLY = False$' "$lab/$source/$front"
    sed 's/^SOC_ONLY = False$/SOC_ONLY = True/' "$lab/$source/$front" > "$dst/front/$front"
done
(cd "$out"; sha256sum */*/* > SHA256SUMS)
