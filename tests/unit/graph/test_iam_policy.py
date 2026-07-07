"""Tests for the IAM policy evaluation primitives.

These verify the core IAM decision algorithm (explicit deny overrides allow),
wildcard action/resource matching, NotAction/NotResource inversion, and the
effective-permission resolution used throughout the attack-path engine.
"""

from __future__ import annotations

from aws_vul_scanner.graph.iam_policy import (
    Decision,
    Effect,
    PermissionSet,
    action_matches,
    parse_policy_document,
    parse_statement,
    resource_matches,
)


class TestActionMatching:
    def test_exact_match_is_case_insensitive(self):
        assert action_matches("s3:GetObject", "s3:getobject")
        assert action_matches("S3:GETOBJECT", "s3:GetObject")

    def test_service_wildcard(self):
        assert action_matches("s3:*", "s3:GetObject")
        assert not action_matches("s3:*", "ec2:RunInstances")

    def test_full_wildcard_matches_everything(self):
        assert action_matches("*", "iam:PassRole")
        assert action_matches("*", "sts:AssumeRole")

    def test_prefix_wildcard(self):
        assert action_matches("iam:Create*", "iam:CreatePolicyVersion")
        assert not action_matches("iam:Create*", "iam:DeletePolicy")

    def test_question_mark_wildcard(self):
        assert action_matches("s3:GetObjec?", "s3:GetObject")


class TestResourceMatching:
    def test_star_matches_all(self):
        assert resource_matches("*", "arn:aws:s3:::anything")

    def test_arn_prefix_wildcard(self):
        assert resource_matches("arn:aws:s3:::my-bucket/*", "arn:aws:s3:::my-bucket/key.txt")
        assert not resource_matches(
            "arn:aws:s3:::my-bucket/*", "arn:aws:s3:::other-bucket/key.txt"
        )

    def test_wildcard_spans_colons(self):
        assert resource_matches("arn:aws:iam::*:role/*", "arn:aws:iam::123456789012:role/admin")


class TestStatementParsing:
    def test_scalar_action_and_resource_normalized_to_lists(self):
        st = parse_statement(
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}
        )
        assert st is not None
        assert st.actions == ("s3:GetObject",)
        assert st.resources == ("arn:aws:s3:::b/*",)
        assert st.effect is Effect.ALLOW

    def test_malformed_statement_returns_none(self):
        assert parse_statement({"Effect": "Maybe", "Action": "*"}) is None
        assert parse_statement("not-a-dict") is None

    def test_condition_flag_is_recorded(self):
        st = parse_statement(
            {
                "Effect": "Allow",
                "Action": "*",
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:username": "bob"}},
            }
        )
        assert st is not None and st.has_conditions is True

    def test_trust_policy_principal_extraction(self):
        st = parse_statement(
            {
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::999999999999:root"},
                "Action": "sts:AssumeRole",
            }
        )
        assert st is not None
        assert "arn:aws:iam::999999999999:root" in st.principals


class TestPermissionSetDecision:
    def _admin_doc(self):
        return {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}

    def test_explicit_deny_overrides_allow(self):
        ps = PermissionSet()
        ps.add(parse_policy_document(self._admin_doc()), "AdministratorAccess")
        ps.add(
            parse_policy_document(
                {
                    "Statement": [
                        {"Effect": "Deny", "Action": "s3:DeleteBucket", "Resource": "*"}
                    ]
                }
            ),
            "guardrail",
        )
        assert ps.decision("s3:GetObject") is Decision.ALLOWED
        assert ps.decision("s3:DeleteBucket") is Decision.DENIED

    def test_implicit_deny_when_no_statement_matches(self):
        ps = PermissionSet()
        ps.add(
            parse_policy_document(
                {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
            ),
            "s3only",
        )
        assert ps.decision("iam:PassRole") is Decision.IMPLICIT_DENY
        assert not ps.allows("iam:PassRole")

    def test_resource_scoping(self):
        ps = PermissionSet()
        ps.add(
            parse_policy_document(
                {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": "s3:GetObject",
                            "Resource": "arn:aws:s3:::secret-bucket/*",
                        }
                    ]
                }
            ),
            "scoped",
        )
        assert ps.allows("s3:GetObject", "arn:aws:s3:::secret-bucket/creds.txt")
        assert not ps.allows("s3:GetObject", "arn:aws:s3:::public-bucket/x")

    def test_not_action_inverts(self):
        ps = PermissionSet()
        ps.add(
            parse_policy_document(
                {
                    "Statement": [
                        {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}
                    ]
                }
            ),
            "poweruser-ish",
        )
        assert ps.allows("s3:GetObject")
        assert not ps.allows("iam:CreateUser")

    def test_is_admin_true_only_for_star_star(self):
        admin = PermissionSet()
        admin.add(parse_policy_document(self._admin_doc()), "admin")
        assert admin.is_admin()

        scoped = PermissionSet()
        scoped.add(
            parse_policy_document(
                {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
            ),
            "s3admin",
        )
        assert not scoped.is_admin()

    def test_allows_any_and_all(self):
        ps = PermissionSet()
        ps.add(
            parse_policy_document(
                {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": ["iam:PassRole", "ec2:RunInstances"],
                            "Resource": "*",
                        }
                    ]
                }
            ),
            "passrole",
        )
        assert ps.allows_all(["iam:PassRole", "ec2:RunInstances"])
        assert ps.allows_any(["iam:PassRole", "lambda:CreateFunction"])
        assert not ps.allows_all(["iam:PassRole", "lambda:CreateFunction"])
