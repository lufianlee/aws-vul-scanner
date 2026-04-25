from __future__ import annotations

import pytest

from aws_vul_scanner.config import Settings
from aws_vul_scanner.models import (
    AttackChain,
    AttackStep,
    Finding,
    Resource,
    ScanResult,
    SeverityLevel,
)


@pytest.fixture
def settings():
    return Settings(
        aws_region="us-east-1",
        mode="single",
        bedrock_model_id="anthropic.claude-sonnet-4-20250514-v1:0",
        bedrock_region="us-east-1",
        log_level="WARNING",
    )


@pytest.fixture
def sample_resource():
    return Resource(
        account_id="123456789012",
        region="us-east-1",
        service="s3",
        resource_type="bucket",
        resource_id="arn:aws:s3:::test-bucket",
        resource_name="test-bucket",
        configuration={
            "BucketName": "test-bucket",
            "PublicAccessBlock": {
                "BlockPublicAcls": False,
                "IgnorePublicAcls": False,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            },
            "Encryption": None,
            "Versioning": "Disabled",
        },
        tags={"Environment": "dev"},
    )


@pytest.fixture
def sample_resources(sample_resource):
    return [
        sample_resource,
        Resource(
            account_id="123456789012",
            region="us-east-1",
            service="iam",
            resource_type="user",
            resource_id="arn:aws:iam::123456789012:user/admin",
            resource_name="admin",
            configuration={
                "UserName": "admin",
                "MFADevices": [],
                "AccessKeys": [
                    {"AccessKeyId": "AKIAEXAMPLE", "Status": "Active", "CreateDate": "2023-01-01"}
                ],
                "AttachedPolicies": [{"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}],
            },
        ),
        Resource(
            account_id="123456789012",
            region="us-east-1",
            service="ec2",
            resource_type="security_group",
            resource_id="sg-12345678",
            resource_name="wide-open-sg",
            configuration={
                "GroupId": "sg-12345678",
                "GroupName": "wide-open-sg",
                "IpPermissions": [
                    {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
                ],
            },
        ),
    ]


@pytest.fixture
def sample_finding():
    return Finding(
        resource_id="arn:aws:s3:::test-bucket",
        account_id="123456789012",
        region="us-east-1",
        service="s3",
        severity=SeverityLevel.HIGH,
        title="S3 Bucket Public Access Not Blocked",
        description="The S3 bucket does not have public access block enabled.",
        standards=["CIS 2.1.5", "NIST AC-3"],
        recommendation="Enable S3 Block Public Access at the bucket level.",
        attack_vector="An attacker could access bucket contents via public URL.",
        evidence={"PublicAccessBlock": {"BlockPublicAcls": False}},
    )


@pytest.fixture
def sample_findings(sample_finding):
    return [
        sample_finding,
        Finding(
            resource_id="arn:aws:iam::123456789012:user/admin",
            account_id="123456789012",
            region="global",
            service="iam",
            severity=SeverityLevel.CRITICAL,
            title="IAM User Without MFA Has Admin Access",
            description="IAM user 'admin' has AdministratorAccess policy but no MFA configured.",
            standards=["CIS 1.10", "NIST IA-2"],
            recommendation="Enable MFA for all IAM users with privileged access.",
            attack_vector="Credential theft leads to full account compromise.",
        ),
    ]


@pytest.fixture
def sample_attack_chain():
    return AttackChain(
        account_id="123456789012",
        title="Public S3 to Admin Privilege Escalation",
        description="An attacker could leverage a public S3 bucket to gain admin access.",
        severity=SeverityLevel.CRITICAL,
        steps=[
            AttackStep(order=1, resource_id="arn:aws:s3:::test-bucket", service="s3", action="Access public bucket", description="Bucket is publicly accessible"),
            AttackStep(order=2, resource_id="arn:aws:iam::123456789012:user/admin", service="iam", action="Use leaked credentials", description="Admin credentials found in bucket"),
        ],
        affected_resources=["arn:aws:s3:::test-bucket", "arn:aws:iam::123456789012:user/admin"],
        mitigation="Block public S3 access and rotate admin credentials.",
    )


@pytest.fixture
def sample_scan_result(sample_resources, sample_findings, sample_attack_chain):
    return ScanResult(
        mode="single",
        accounts=["123456789012"],
        regions=["us-east-1"],
        services=["s3", "iam", "ec2"],
        standards=["cis", "nist", "owasp"],
        resources=sample_resources,
        findings=sample_findings,
        attack_chains=[sample_attack_chain],
        status="completed",
    )
