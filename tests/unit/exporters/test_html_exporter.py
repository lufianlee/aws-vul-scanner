from pathlib import Path

from aws_vul_scanner.exporters.html_exporter import export_html, export_html_string


class TestHtmlExporter:
    def test_export_creates_file(self, sample_scan_result, tmp_path):
        path = export_html(sample_scan_result, tmp_path / "report.html")
        assert path.exists()

    def test_export_contains_findings(self, sample_scan_result, tmp_path):
        path = export_html(sample_scan_result, tmp_path / "report.html")
        content = path.read_text()
        assert "S3 Bucket Public Access Not Blocked" in content
        assert "IAM User Without MFA Has Admin Access" in content
        assert sample_scan_result.scan_id in content

    def test_export_contains_severity(self, sample_scan_result, tmp_path):
        path = export_html(sample_scan_result, tmp_path / "report.html")
        content = path.read_text()
        assert "CRITICAL" in content
        assert "HIGH" in content

    def test_export_contains_attack_chains(self, sample_scan_result, tmp_path):
        path = export_html(sample_scan_result, tmp_path / "report.html")
        content = path.read_text()
        assert "Attack Chains" in content
        assert "Public S3 to Admin Privilege Escalation" in content

    def test_export_string(self, sample_scan_result):
        html = export_html_string(sample_scan_result)
        assert "<!DOCTYPE html>" in html
        assert "AWS Vulnerability Scan Report" in html

    def test_empty_scan(self, tmp_path):
        from aws_vul_scanner.models import ScanResult
        result = ScanResult(status="completed", accounts=["123456789012"])
        path = export_html(result, tmp_path / "empty.html")
        content = path.read_text()
        assert "Total Resources" in content
