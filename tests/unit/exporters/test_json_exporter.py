import json
from pathlib import Path

from aws_vul_scanner.exporters.json_exporter import export_json, export_json_string
from aws_vul_scanner.models import ScanResult


class TestJsonExporter:
    def test_export_creates_file(self, sample_scan_result, tmp_path):
        path = export_json(sample_scan_result, tmp_path / "out.json")
        assert path.exists()

    def test_export_valid_json(self, sample_scan_result, tmp_path):
        path = export_json(sample_scan_result, tmp_path / "out.json")
        with open(path) as f:
            data = json.load(f)
        assert data["status"] == "completed"
        assert len(data["findings"]) == 2
        assert len(data["resources"]) == 3

    def test_roundtrip(self, sample_scan_result, tmp_path):
        path = export_json(sample_scan_result, tmp_path / "out.json")
        with open(path) as f:
            data = json.load(f)
        restored = ScanResult.model_validate(data)
        assert restored.scan_id == sample_scan_result.scan_id
        assert len(restored.findings) == len(sample_scan_result.findings)

    def test_export_string(self, sample_scan_result):
        json_str = export_json_string(sample_scan_result)
        data = json.loads(json_str)
        assert data["mode"] == "single"
