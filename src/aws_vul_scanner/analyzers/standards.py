from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class StandardName(str, Enum):
    WELL_ARCHITECTED = "well_architected"
    OWASP = "owasp"
    CIS = "cis"
    NIST = "nist"
    CSA = "csa"
    OFFENSIVE = "offensive"


@dataclass(frozen=True)
class SecurityStandard:
    key: StandardName
    name: str
    description: str
    focus_areas: list[str] = field(default_factory=list)


_STANDARDS: dict[str, SecurityStandard] = {
    "well_architected": SecurityStandard(
        key=StandardName.WELL_ARCHITECTED,
        name="AWS Well-Architected Framework - Security Pillar",
        description=(
            "The AWS Well-Architected Framework Security Pillar describes how to take "
            "advantage of cloud technologies to protect data, systems, and assets in a "
            "way that can improve your security posture. It covers identity and access "
            "management, detection, infrastructure protection, data protection, and "
            "incident response."
        ),
        focus_areas=[
            "Identity and access management (IAM policies, MFA, least privilege)",
            "Detection and monitoring (CloudTrail, GuardDuty, Security Hub, VPC Flow Logs)",
            "Infrastructure protection (VPC design, security groups, NACLs, WAF)",
            "Data protection at rest and in transit (KMS, TLS, S3 encryption)",
            "Incident response preparedness (automation, forensic capabilities)",
            "Secure workload operation (account separation, managed services)",
        ],
    ),
    "owasp": SecurityStandard(
        key=StandardName.OWASP,
        name="OWASP Cloud-Native Application Security Top 10",
        description=(
            "The OWASP Cloud-Native Application Security Top 10 identifies the most "
            "critical security risks in cloud-native applications. It covers "
            "misconfiguration, injection flaws, authentication issues, logging gaps, "
            "secrets management, encryption, access control, network security, data "
            "storage, and incident response."
        ),
        focus_areas=[
            "Insecure cloud/container/orchestration configuration",
            "Injection flaws in cloud context (Lambda, SSM, CloudFormation)",
            "Improper authentication and authorization",
            "Insufficient logging and monitoring",
            "Insecure secrets management (plaintext secrets, missing rotation)",
            "Missing or insecure encryption (at rest and in transit)",
            "Broken access control (public resources, overly permissive policies)",
            "Insecure network configuration (VPC design, security groups)",
            "Insecure data storage and processing (backups, versioning, sharing)",
            "Insufficient incident response capability",
        ],
    ),
    "cis": SecurityStandard(
        key=StandardName.CIS,
        name="CIS Amazon Web Services Foundations Benchmark v3.0",
        description=(
            "The CIS AWS Foundations Benchmark provides prescriptive guidance for "
            "configuring security options for a subset of AWS services. It covers "
            "identity and access management, storage, logging, monitoring, and "
            "networking with specific, auditable control requirements."
        ),
        focus_areas=[
            "IAM configuration (root account, MFA, password policy, access keys, credential rotation)",
            "S3 bucket security (encryption, public access blocking, MFA delete, HTTPS enforcement)",
            "EBS and RDS encryption at rest",
            "CloudTrail configuration (all regions, log validation, encryption, integration)",
            "AWS Config enablement across all regions",
            "VPC Flow Logs enablement",
            "KMS key rotation",
            "CloudWatch log metric filters and alarms for security events",
            "Security group and NACL configuration (restrict admin ports)",
            "Default security group restrictions",
            "EC2 IMDSv2 enforcement",
        ],
    ),
    "nist": SecurityStandard(
        key=StandardName.NIST,
        name="NIST SP 800-53 Rev 5 - Security and Privacy Controls",
        description=(
            "NIST Special Publication 800-53 provides a catalog of security and privacy "
            "controls for information systems and organizations. It is the foundation "
            "for FedRAMP compliance and maps to many other frameworks. Controls cover "
            "access control, audit, configuration management, incident response, system "
            "protection, and integrity."
        ),
        focus_areas=[
            "Access control (AC) - least privilege, separation of duties, account management",
            "Audit and accountability (AU) - logging, log protection, retention, review",
            "Configuration management (CM) - baseline configs, least functionality, inventory",
            "Contingency planning (CP) - backups, recovery, alternate storage",
            "Identification and authentication (IA) - MFA, strong authenticators, credential management",
            "Incident response (IR) - automated handling, monitoring, reporting",
            "System and communications protection (SC) - boundary protection, encryption, TLS",
            "System and information integrity (SI) - patching, malware protection, monitoring",
            "Risk assessment (RA) - vulnerability scanning and monitoring",
        ],
    ),
    "csa": SecurityStandard(
        key=StandardName.CSA,
        name="CSA Cloud Controls Matrix (CCM) v4",
        description=(
            "The Cloud Security Alliance Cloud Controls Matrix is a cybersecurity "
            "control framework for cloud computing. It maps to other standards (ISO "
            "27001, NIST, PCI-DSS, COBIT) and provides cloud-specific security "
            "controls across 17 domains covering the full lifecycle of cloud services."
        ),
        focus_areas=[
            "Application and interface security (AIS) - secure APIs, input validation",
            "Business continuity and operational resilience (BCR) - multi-AZ, DR, retention",
            "Change control and configuration management (CCC) - Config, drift detection",
            "Cryptography, encryption, and key management (CEK) - KMS, key rotation, algorithms",
            "Data security and privacy (DSP) - classification, secure disposal, data flow",
            "Identity and access management (IAM) - MFA, least privilege, access reviews",
            "Infrastructure and virtualization security (IVS) - VPC, security groups, hardening",
            "Logging and monitoring (LOG) - audit logs, protection, alerting, anomaly detection",
            "Security incident management (SEF) - incident response, triage, forensics",
            "Threat and vulnerability management (TVM) - scanning, patching, penetration testing",
        ],
    ),
    "offensive": SecurityStandard(
        key=StandardName.OFFENSIVE,
        name="Offensive Security / Penetration Testing Perspective",
        description=(
            "Analysis from the perspective of an AWS red team operator and penetration "
            "tester. Identifies exploitable attack paths using known techniques, tools "
            "(Pacu, ScoutSuite, Prowler), and real-world breach patterns. Focuses on "
            "what an attacker would actually do with each misconfiguration."
        ),
        focus_areas=[
            "Initial access vectors (public exposure, SSRF, credential exposure, unauthenticated endpoints)",
            "Privilege escalation via IAM misconfigurations (PassRole, CreatePolicy, AssumeRole chains)",
            "Lateral movement between resources and accounts (VPC peering, cross-account roles, SSM)",
            "Data exfiltration paths (S3, RDS snapshots, AMI sharing, DNS exfiltration)",
            "Persistence mechanisms (backdoor IAM users, Lambda code modification, EventBridge rules)",
            "Impact and destruction potential (ransomware, deletion, cryptomining, account lockout)",
            "AWS-specific attack techniques (MITRE ATT&CK Cloud, Pacu modules, known breach patterns)",
        ],
    ),
}


def get_standards(names: list[str]) -> list[SecurityStandard]:
    """Return SecurityStandard instances for the given standard key names.

    Unknown names are silently skipped so that callers can pass arbitrary
    comma-separated config values without crashing.
    """
    result: list[SecurityStandard] = []
    for name in names:
        normalized = name.strip().lower()
        if normalized in _STANDARDS:
            result.append(_STANDARDS[normalized])
    return result


def all_standards() -> list[SecurityStandard]:
    """Return all available security standards."""
    return list(_STANDARDS.values())
