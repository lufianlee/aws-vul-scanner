from typer.testing import CliRunner

from aws_vul_scanner.cli.main import app

runner = CliRunner()


class TestCLI:
    def test_help(self):
        result = runner.invoke(app, ["--help"])
        assert result.exit_code == 0
        assert "AWS Vulnerability Scanner" in result.stdout

    def test_scan_help(self):
        result = runner.invoke(app, ["scan", "--help"])
        assert result.exit_code == 0
        assert "run" in result.stdout

    def test_scan_run_help(self):
        result = runner.invoke(app, ["scan", "run", "--help"])
        assert result.exit_code == 0
        assert "--mode" in result.stdout
        assert "--regions" in result.stdout
        assert "--services" in result.stdout
        assert "--s3" in result.stdout

    def test_export_help(self):
        result = runner.invoke(app, ["export", "--help"])
        assert result.exit_code == 0
        assert "csv" in result.stdout
        assert "json" in result.stdout
        assert "html" in result.stdout
        assert "s3" in result.stdout

    def test_list_help(self):
        result = runner.invoke(app, ["list", "--help"])
        assert result.exit_code == 0
        assert "services" in result.stdout
        assert "regions" in result.stdout
        assert "accounts" in result.stdout

    def test_list_services(self):
        result = runner.invoke(app, ["list", "services"])
        assert result.exit_code == 0
        assert "Supported Services" in result.stdout
