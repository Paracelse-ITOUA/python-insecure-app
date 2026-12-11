import json

for image in ("vulnerable", "hardened"):

    with open(f"reports/trivy-{image}.json", encoding="utf-8") as f:
        report = json.load(f)

    vulns = [
        v
        for result in report["Results"]
        for v in result.get("Vulnerabilities") or []
    ]

    print(f"\nIMAGE : {image.upper()}")
    print(f"TOTAL : {len(vulns)}")

    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        count = sum(v["Severity"] == severity for v in vulns)
        print(f"{severity:<10} : {count}")
