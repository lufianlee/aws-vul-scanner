"""End-to-end attack-path engine tests against synthetic vulnerable environments.

Each test constructs a specific known-vulnerable (or known-safe) AWS
configuration and asserts the engine discovers exactly the expected attack
chain — real input, real expected output, no trivial assertions.
"""

from __future__ import annotations

from aws_vul_scanner.graph import AttackPathEngine
from aws_vul_scanner.models import SeverityLevel

from tests.unit.graph import fixtures as fx


def _objectives(chains):
    return {c.objective for c in chains}


def _find(chains, *, objective=None, terminal_substr=None):
    out = []
    for c in chains:
        if objective and c.objective != objective:
            continue
        if terminal_substr and terminal_substr not in (c.affected_resources[-1] if c.affected_resources else ""):
            continue
        out.append(c)
    return out


class TestInternetToDataExfil:
    """Internet -> public EC2 (IMDSv1) -> instance role -> read secret."""

    def _env(self):
        return [
            fx.security_group("sg-web", world_open_ports=[("tcp", 22, 22)]),
            fx.ec2_instance("i-app", public_ip="1.2.3.4", sg_ids=["sg-web"], profile_role="AppRole", imdsv1=True),
            fx.iam_role(
                "AppRole",
                trust=fx.trust_service("ec2.amazonaws.com"),
                inline={
                    "read": fx.allow(
                        "secretsmanager:GetSecretValue",
                        f"arn:aws:secretsmanager:us-east-1:{fx.ACCOUNT}:secret:db-creds",
                    )
                },
            ),
            fx.secret("db-creds"),
        ]

    def test_finds_critical_exfil_chain(self):
        chains = AttackPathEngine().analyze(self._env())
        exfil = _find(chains, objective="data_exfiltration")
        assert exfil, "expected a data exfiltration chain from the internet"
        chain = exfil[0]
        assert chain.severity is SeverityLevel.CRITICAL
        assert chain.entry_point == "Internet (0.0.0.0/0)"
        # 3 hops: internet->instance, instance->role, role->secret
        assert [s.action for s in chain.steps] == [
            "network_reachable",
            "runs_as",
            "can_access_data",
        ]
        assert chain.affected_resources[-1].endswith("secret:db-creds")
        assert "T1190" in chain.mitre_techniques
        assert chain.source == "deterministic"
        assert chain.confidence >= 0.9

    def test_imdsv2_still_reachable_but_flagged(self):
        # With IMDSv2 required, the network hop still exists; the engine should
        # not claim IMDSv1 in the rationale.
        env = self._env()
        # swap instance to IMDSv2
        env[1] = fx.ec2_instance("i-app", public_ip="1.2.3.4", sg_ids=["sg-web"], profile_role="AppRole", imdsv1=False)
        chains = AttackPathEngine().analyze(env)
        net_steps = [s for c in chains for s in c.steps if s.action == "network_reachable"]
        assert net_steps
        assert all("IMDSv1" not in s.description for s in net_steps)


class TestPrivateInstanceIsSafe:
    """An instance with no public IP yields no internet-sourced chain."""

    def test_no_chain_without_public_exposure(self):
        env = [
            fx.security_group("sg-web", world_open_ports=[("tcp", 22, 22)]),
            fx.ec2_instance("i-app", public_ip="", sg_ids=["sg-web"], profile_role="AppRole"),
            fx.iam_role("AppRole", trust=fx.trust_service("ec2.amazonaws.com"),
                        inline={"read": fx.allow("secretsmanager:GetSecretValue")}),
            fx.secret("db-creds"),
        ]
        chains = AttackPathEngine().analyze(env)
        internet_chains = [c for c in chains if c.entry_point == "Internet (0.0.0.0/0)"]
        assert internet_chains == []


class TestClosedSecurityGroupIsSafe:
    def test_public_ip_but_no_open_ports(self):
        env = [
            fx.security_group("sg-web", world_open_ports=[]),  # no world-open ingress
            fx.ec2_instance("i-app", public_ip="1.2.3.4", sg_ids=["sg-web"], profile_role="AppRole"),
            fx.iam_role("AppRole", trust=fx.trust_service("ec2.amazonaws.com")),
        ]
        chains = AttackPathEngine().analyze(env)
        assert [c for c in chains if c.entry_point.startswith("Internet")] == []


class TestInPlacePrivesc:
    """A low-privilege user with iam:CreatePolicyVersion can self-escalate."""

    def test_create_policy_version_privesc(self):
        env = [
            fx.iam_user("lowpriv", inline={"p": fx.allow("iam:CreatePolicyVersion")}),
        ]
        chains = AttackPathEngine().analyze(env)
        privesc = _find(chains, objective="privilege_escalation")
        assert privesc
        chain = privesc[0]
        assert chain.severity is SeverityLevel.HIGH
        assert chain.entry_point == "lowpriv"
        assert any("CreatePolicyVersion" in (s.technique or "") for s in chain.steps)
        assert "T1548" in chain.mitre_techniques

    def test_admin_user_produces_no_privesc(self):
        env = [fx.iam_user("root-like", inline={"p": fx.allow("*")})]
        chains = AttackPathEngine().analyze(env)
        assert _find(chains, objective="privilege_escalation") == []


class TestPassRolePrivesc:
    """iam:PassRole + lambda:CreateFunction/Invoke on an admin role == admin."""

    def test_passrole_to_admin_lambda_role(self):
        env = [
            fx.iam_policy("AdminManaged", fx.allow("*")),
            fx.iam_user(
                "deployer",
                inline={
                    "p": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {"Effect": "Allow", "Action": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"], "Resource": "*"}
                        ],
                    }
                },
            ),
            fx.iam_role(
                "LambdaAdminRole",
                trust=fx.trust_service("lambda.amazonaws.com"),
                attached=[("AdminManaged", f"arn:aws:iam::{fx.ACCOUNT}:policy/AdminManaged")],
            ),
        ]
        chains = AttackPathEngine().analyze(env)
        privesc = _find(chains, objective="privilege_escalation")
        # deployer -> LambdaAdminRole (admin) via PassRole
        assert any(
            c.entry_point == "deployer" and any("PassRole" in (s.technique or "") for s in c.steps)
            for c in privesc
        ), [(c.entry_point, [s.technique for s in c.steps]) for c in privesc]

    def test_passrole_requires_matching_service_trust(self):
        # Attacker can pass roles to Lambda, but the only admin role trusts EC2,
        # not Lambda -- so the pass would fail and must NOT be reported.
        env = [
            fx.iam_user(
                "deployer",
                inline={
                    "p": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {"Effect": "Allow", "Action": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"], "Resource": "*"}
                        ],
                    }
                },
            ),
            # Admin role that only EC2 can assume.
            fx.iam_role("EC2AdminRole", trust=fx.trust_service("ec2.amazonaws.com"), inline={"a": fx.allow("*")}),
        ]
        chains = AttackPathEngine().analyze(env)
        privesc = _find(chains, objective="privilege_escalation")
        assert all("EC2AdminRole" not in (c.affected_resources[-1] if c.affected_resources else "") for c in privesc)

    def test_passrole_scoped_to_nonadmin_role_is_not_privesc(self):
        # PassRole limited to a specific non-admin role should not yield admin.
        env = [
            fx.iam_user(
                "deployer",
                inline={
                    "p": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {"Effect": "Allow", "Action": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"], "Resource": f"arn:aws:iam::{fx.ACCOUNT}:role/WeakRole"}
                        ],
                    }
                },
            ),
            fx.iam_role("WeakRole", trust=fx.trust_service("lambda.amazonaws.com"),
                        inline={"r": fx.allow("s3:ListBucket")}),
            fx.iam_role("AdminRole", trust=fx.trust_service("lambda.amazonaws.com"),
                        inline={"a": fx.allow("*")}),
        ]
        chains = AttackPathEngine().analyze(env)
        # No chain should reach the admin role, because PassRole is scoped to WeakRole.
        for c in _find(chains, objective="privilege_escalation"):
            assert "AdminRole" not in (c.affected_resources[-1] if c.affected_resources else "")


class TestRoleTakeover:
    """iam:PutRolePolicy on a role lets an attacker make it admin."""

    def test_put_role_policy_takeover(self):
        env = [
            fx.iam_user(
                "eng",
                inline={"p": fx.allow("iam:PutRolePolicy", f"arn:aws:iam::{fx.ACCOUNT}:role/CICDRole")},
            ),
            fx.iam_role("CICDRole", trust=fx.trust_service("codebuild.amazonaws.com"),
                        inline={"r": fx.allow("s3:GetObject")}),
        ]
        chains = AttackPathEngine().analyze(env)
        privesc = _find(chains, objective="privilege_escalation")
        assert any(
            c.entry_point == "eng" and "CICDRole" in c.affected_resources[-1]
            for c in privesc
        )


class TestCrossAccountTrust:
    """A role whose trust admits an external account root is an inbound path."""

    def test_external_admin_role_trust(self):
        external = "arn:aws:iam::999999999999:root"
        env = [
            fx.iam_role("PartnerAccess", trust=fx.trust_principal(external), inline={"a": fx.allow("*")}),
        ]
        chains = AttackPathEngine().analyze(env)
        privesc = _find(chains, objective="privilege_escalation")
        assert any(c.entry_point == external for c in privesc), [c.entry_point for c in privesc]
        chain = next(c for c in privesc if c.entry_point == external)
        assert chain.severity is SeverityLevel.CRITICAL
        assert "T1199" in chain.mitre_techniques

    def test_conditional_trust_lowers_confidence(self):
        external = "arn:aws:iam::999999999999:root"
        env = [
            fx.iam_role(
                "PartnerAccess",
                trust=fx.trust_principal(external, condition={"StringEquals": {"sts:ExternalId": "abc"}}),
                inline={"a": fx.allow("*")},
            ),
        ]
        chains = AttackPathEngine().analyze(env)
        chain = next(c for c in chains if c.entry_point == external)
        assert chain.confidence < 1.0


class TestPublicBucketExposure:
    def test_public_bucket_is_direct_exfil(self):
        env = [fx.s3_bucket("company-backups", public=True)]
        chains = AttackPathEngine().analyze(env)
        exfil = _find(chains, objective="data_exfiltration")
        assert any("company-backups" in c.affected_resources[-1] for c in exfil)

    def test_locked_bucket_is_safe(self):
        env = [fx.s3_bucket("company-backups", public=False)]
        chains = AttackPathEngine().analyze(env)
        assert [c for c in chains if c.entry_point.startswith("Internet")] == []


class TestPublicLambdaUrl:
    def test_function_url_no_auth_reachable(self):
        env = [
            fx.iam_role("FnRole", trust=fx.trust_service("lambda.amazonaws.com"),
                        inline={"r": fx.allow("dynamodb:Scan", f"arn:aws:dynamodb:us-east-1:{fx.ACCOUNT}:table/pii")}),
            fx.lambda_fn("public-api", f"arn:aws:iam::{fx.ACCOUNT}:role/FnRole", url_auth="NONE"),
            fx.dynamodb_table("pii"),
        ]
        chains = AttackPathEngine().analyze(env)
        exfil = _find(chains, objective="data_exfiltration")
        assert any(c.affected_resources[-1].endswith("table/pii") for c in exfil)


class TestEmptyAndSafe:
    def test_empty_environment(self):
        assert AttackPathEngine().analyze([]) == []

    def test_fully_locked_down_environment(self):
        env = [
            fx.iam_user("readonly", attached=[("ReadOnlyAccess", "arn:aws:iam::aws:policy/ReadOnlyAccess")]),
            fx.s3_bucket("logs", public=False),
            fx.ec2_instance("i-1", public_ip="", profile_role=""),
        ]
        chains = AttackPathEngine().analyze(env)
        assert _find(chains, objective="privilege_escalation") == []
        assert [c for c in chains if c.entry_point.startswith("Internet")] == []
