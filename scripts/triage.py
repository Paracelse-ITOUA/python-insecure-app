#!/usr/bin/env python3

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_json(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


def get_severity(vuln):
    cvss = vuln.get("CVSS", {}).get("nvd", {}).get("V3Score")

    if cvss is not None:
        return 3 if cvss >= 9 else 2 if cvss >= 7 else 1

    return {
        "CRITICAL": 3,
        "HIGH": 2,
        "MEDIUM": 1,
        "LOW": 1,
    }.get(vuln.get("Severity"), 3)


def get_exploitability(cve, context, kev):
    if context.get("reachability") == "not_reachable":
        return 0
    if cve in kev:
        return 3
    if context.get("public_exploit") is False:
        return 1
    return 2


def get_priority(score):
    if score >= 19:
        return "P0", "24h"
    if score >= 12:
        return "P1", "72h"
    if score >= 6:
        return "P2", "15j"
    if score >= 1:
        return "P3", "30j"
    return "P4", "90j"


def main():
    report = load_json("reports/trivy-report.json")
    context = load_json("labs/triage-sca/context.json")
    kev_data = load_json("reports/cisa-kev.json")

    kev = {
        item["cveID"]
        for item in kev_data["vulnerabilities"]
    }

    results = report.get("Results")

    if not results:
        raise ValueError("Aucune cible analysee dans le rapport Trivy")

    findings = []

    for result in results:
        for vuln in result.get("Vulnerabilities") or []:
            cve = vuln["VulnerabilityID"]
            ctx = context.get(cve, {})

            asset = ctx.get("asset", 3)
            severity = get_severity(vuln)
            exploitability = get_exploitability(cve, ctx, kev)

            score = asset * severity * exploitability
            priority, sla = get_priority(score)

            findings.append((
                cve,
                vuln["PkgName"],
                asset,
                severity,
                exploitability,
                score,
                priority,
                sla,
            ))

    findings.sort(key=lambda item: item[5], reverse=True)

    print(f"{'CVE':<22} {'PACKAGE':<16} A  S  E  SCORE  PRIORITY  SLA")
    print("-" * 80)

    for cve, pkg, a, s, e, score, priority, sla in findings:
        print(
            f"{cve:<22} {pkg:<16} {a}  {s}  {e}  "
            f"{score:>5}  {priority:<8}  {sla}"
        )

    print("\nSUMMARY")
    print("-" * 80)

    for priority in ["P0", "P1", "P2", "P3", "P4"]:
        count = sum(item[6] == priority for item in findings)
        print(f"{priority}: {count}")

    blocked = any(item[6] in ("P0", "P1") for item in findings)

    print(f"\nTotal vulnerabilities: {len(findings)}")
    print("QUALITY GATE:", "FAIL" if blocked else "PASS")

    return 1 if blocked else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"ERROR: {error}")
        raise SystemExit(2) from None
