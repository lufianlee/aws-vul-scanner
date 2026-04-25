from __future__ import annotations

import csv
import json
from io import StringIO
from pathlib import Path

from aws_vul_scanner.models import Finding, Resource, ScanResult


def export_resources_csv(result: ScanResult, output_dir: str | Path) -> list[Path]:
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    by_account: dict[str, list[Resource]] = {}
    for r in result.resources:
        by_account.setdefault(r.account_id, []).append(r)

    findings_by_resource: dict[str, list[Finding]] = {}
    for f in result.findings:
        findings_by_resource.setdefault(f.resource_id, []).append(f)

    paths: list[Path] = []
    for account_id, resources in by_account.items():
        path = output_dir / f"resources_{account_id}.csv"
        with open(path, "w", newline="", encoding="utf-8") as fp:
            writer = csv.writer(fp)
            writer.writerow([
                "account_id",
                "region",
                "service",
                "resource_type",
                "resource_id",
                "resource_name",
                "tags",
                "finding_count",
                "highest_severity",
                "finding_titles",
            ])
            for r in sorted(resources, key=lambda x: (x.service, x.resource_type)):
                rf = findings_by_resource.get(r.resource_id, [])
                severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
                highest = "NONE"
                if rf:
                    highest = min(rf, key=lambda f: severity_order.get(f.severity.value, 5)).severity.value
                writer.writerow([
                    r.account_id,
                    r.region,
                    r.service,
                    r.resource_type,
                    r.resource_id,
                    r.resource_name,
                    json.dumps(r.tags, ensure_ascii=False) if r.tags else "",
                    len(rf),
                    highest,
                    "; ".join(f.title for f in rf) if rf else "",
                ])
        paths.append(path)

    return paths


def export_resources_csv_string(result: ScanResult) -> str:
    buf = StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "account_id", "region", "service", "resource_type",
        "resource_id", "resource_name", "tags",
    ])
    for r in result.resources:
        writer.writerow([
            r.account_id, r.region, r.service, r.resource_type,
            r.resource_id, r.resource_name,
            json.dumps(r.tags, ensure_ascii=False) if r.tags else "",
        ])
    return buf.getvalue()
