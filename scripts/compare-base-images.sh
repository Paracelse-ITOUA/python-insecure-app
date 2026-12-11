#!/usr/bin/env bash

set -euo pipefail

mkdir -p reports

# Fichier d'exclusion volontairement vide.
IGNORE_FILE=$(mktemp reports/.trivyignore.XXXXXX)
trap 'rm -f "$IGNORE_FILE"' EXIT

scan_image() {
    local name="$1"
    local image="$2"

    echo
    echo "=================================================="
    echo "$name"
    echo "$image"
    echo "=================================================="

    docker pull "$image"

    trivy image \
        --scanners vuln \
        --severity HIGH,CRITICAL \
        --ignore-unfixed=false \
        --ignorefile "$IGNORE_FILE" \
        --format json \
        --exit-code 0 \
        --output "reports/trivy-base-${name}.json" \
        "$image"
}

scan_image google-distroless \
    gcr.io/distroless/python3-debian13:nonroot

scan_image chainguard \
    cgr.dev/chainguard/python:latest

scan_image chainguard-pinned \
    cgr.dev/chainguard/python:latest@sha256:d8ff1d44bbfbff05a16cddf89034db28b13ad4a53ff9064b131f543970adec96

python - <<'PY'
import json
from pathlib import Path

print()
print(f"{'IMAGE':<25} {'HIGH':>6} {'CRITICAL':>10} {'UNIQUE':>8} {'FIXABLE':>9}")
print("-" * 65)

for report in sorted(Path("reports").glob("trivy-base-*.json")):
    data = json.loads(report.read_text(encoding="utf-8"))

    vulns = [
        vuln
        for result in data.get("Results", [])
        for vuln in result.get("Vulnerabilities") or []
    ]

    high = sum(v["Severity"] == "HIGH" for v in vulns)
    critical = sum(v["Severity"] == "CRITICAL" for v in vulns)
    unique = len({v["VulnerabilityID"] for v in vulns})
    fixable = sum(bool(v.get("FixedVersion")) for v in vulns)

    name = report.stem.removeprefix("trivy-base-")

    print(
        f"{name:<25} {high:>6} {critical:>10} "
        f"{unique:>8} {fixable:>9}"
    )
PY