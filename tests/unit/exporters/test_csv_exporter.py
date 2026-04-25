import csv
from io import StringIO
from pathlib import Path

from aws_vul_scanner.exporters.csv_exporter import export_resources_csv, export_resources_csv_string


class TestCsvExporter:
    def test_export_creates_files(self, sample_scan_result, tmp_path):
        paths = export_resources_csv(sample_scan_result, tmp_path)
        assert len(paths) == 1
        assert paths[0].name == "resources_123456789012.csv"
        assert paths[0].exists()

    def test_export_csv_content(self, sample_scan_result, tmp_path):
        paths = export_resources_csv(sample_scan_result, tmp_path)
        with open(paths[0]) as f:
            reader = csv.DictReader(f)
            rows = list(reader)
        assert len(rows) == 3
        services = {r["service"] for r in rows}
        assert services == {"s3", "iam", "ec2"}

    def test_export_csv_severity(self, sample_scan_result, tmp_path):
        paths = export_resources_csv(sample_scan_result, tmp_path)
        with open(paths[0]) as f:
            reader = csv.DictReader(f)
            rows = list(reader)
        s3_row = next(r for r in rows if r["service"] == "s3")
        assert s3_row["highest_severity"] == "HIGH"
        assert int(s3_row["finding_count"]) == 1

    def test_export_csv_string(self, sample_scan_result):
        csv_str = export_resources_csv_string(sample_scan_result)
        reader = csv.DictReader(StringIO(csv_str))
        rows = list(reader)
        assert len(rows) == 3

    def test_multiple_accounts(self, sample_scan_result, tmp_path):
        from aws_vul_scanner.models import Resource
        sample_scan_result.resources.append(
            Resource(
                account_id="999999999999",
                region="eu-west-1",
                service="s3",
                resource_type="bucket",
                resource_id="arn:aws:s3:::other-bucket",
            )
        )
        paths = export_resources_csv(sample_scan_result, tmp_path)
        assert len(paths) == 2
        names = {p.name for p in paths}
        assert "resources_123456789012.csv" in names
        assert "resources_999999999999.csv" in names
