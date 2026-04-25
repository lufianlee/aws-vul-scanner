from aws_vul_scanner.models import (
    AttackChain,
    AttackStep,
    Finding,
    Resource,
    ScanResult,
    SeverityLevel,
)


class TestResource:
    def test_create_with_defaults(self):
        r = Resource(
            account_id="111111111111",
            region="us-east-1",
            service="s3",
            resource_type="bucket",
            resource_id="arn:aws:s3:::my-bucket",
        )
        assert r.account_id == "111111111111"
        assert r.resource_name == ""
        assert r.configuration == {}
        assert r.tags == {}
        assert r.collected_at is not None

    def test_create_with_full_config(self, sample_resource):
        assert sample_resource.service == "s3"
        assert sample_resource.configuration["BucketName"] == "test-bucket"
        assert sample_resource.tags["Environment"] == "dev"


class TestFinding:
    def test_severity_enum(self):
        assert SeverityLevel.CRITICAL.value == "CRITICAL"
        assert SeverityLevel("HIGH") == SeverityLevel.HIGH

    def test_finding_has_uuid(self, sample_finding):
        assert len(sample_finding.finding_id) == 36

    def test_finding_fields(self, sample_finding):
        assert sample_finding.severity == SeverityLevel.HIGH
        assert "CIS 2.1.5" in sample_finding.standards
        assert sample_finding.attack_vector is not None


class TestAttackChain:
    def test_chain_with_steps(self, sample_attack_chain):
        assert len(sample_attack_chain.steps) == 2
        assert sample_attack_chain.steps[0].order == 1
        assert sample_attack_chain.steps[1].order == 2
        assert len(sample_attack_chain.affected_resources) == 2

    def test_chain_severity(self, sample_attack_chain):
        assert sample_attack_chain.severity == SeverityLevel.CRITICAL


class TestScanResult:
    def test_default_status(self):
        r = ScanResult()
        assert r.status == "pending"
        assert r.scan_id
        assert r.resources == []

    def test_completed_scan(self, sample_scan_result):
        assert sample_scan_result.status == "completed"
        assert len(sample_scan_result.resources) == 3
        assert len(sample_scan_result.findings) == 2
        assert len(sample_scan_result.attack_chains) == 1

    def test_json_serialization(self, sample_scan_result):
        data = sample_scan_result.model_dump(mode="json")
        assert data["status"] == "completed"
        assert len(data["findings"]) == 2
        restored = ScanResult.model_validate(data)
        assert restored.scan_id == sample_scan_result.scan_id
        assert len(restored.findings) == 2
