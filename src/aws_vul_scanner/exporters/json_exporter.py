from __future__ import annotations

import json
from pathlib import Path

from aws_vul_scanner.models import ScanResult


def export_json(result: ScanResult, output_path: str | Path) -> Path:
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    data = result.model_dump(mode="json")
    with open(output_path, "w", encoding="utf-8") as fp:
        json.dump(data, fp, indent=2, ensure_ascii=False, default=str)
    return output_path


def export_json_string(result: ScanResult) -> str:
    return json.dumps(result.model_dump(mode="json"), indent=2, ensure_ascii=False, default=str)
