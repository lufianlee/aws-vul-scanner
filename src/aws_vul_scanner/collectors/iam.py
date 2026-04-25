"""IAM resource collector -- global service.

Collects users, roles, customer-managed policies, groups, and the account
password policy with full configuration details needed for LLM vulnerability
analysis.
"""

from __future__ import annotations

import json
import urllib.parse
from typing import Any

from botocore.exceptions import ClientError

from aws_vul_scanner.collectors import register_collector
from aws_vul_scanner.collectors.base import BaseCollector
from aws_vul_scanner.models import Resource
from aws_vul_scanner.utils.pagination import paginate


@register_collector
class IAMCollector(BaseCollector):
    service_name = "iam"

    @property
    def _is_global(self) -> bool:
        return True

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------

    def collect(self) -> list[Resource]:
        resources: list[Resource] = []
        region = "global"
        client = self._get_client("iam")

        resources.extend(self._collect_users(client, region))
        resources.extend(self._collect_roles(client, region))
        resources.extend(self._collect_policies(client, region))
        resources.extend(self._collect_groups(client, region))
        resources.extend(self._collect_password_policy(client, region))

        self.logger.info("iam_collection_complete", resource_count=len(resources))
        return resources

    # ------------------------------------------------------------------
    # Users
    # ------------------------------------------------------------------

    def _collect_users(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            users = paginate(client, "list_users", "Users")
        except ClientError as exc:
            self.logger.warning("iam_list_users_failed", error=str(exc))
            return resources

        for user in users:
            user_name = user["UserName"]
            try:
                config = self._enrich_user(client, user)
                resources.append(
                    self._build_resource(
                        region=region,
                        resource_type="user",
                        resource_id=user["Arn"],
                        resource_name=user_name,
                        configuration=config,
                        tags=self._parse_tags(user.get("Tags")),
                    )
                )
            except ClientError as exc:
                self.logger.warning("iam_user_enrich_failed", user=user_name, error=str(exc))
        return resources

    def _enrich_user(self, client: Any, user: dict) -> dict[str, Any]:
        user_name = user["UserName"]
        config: dict[str, Any] = {
            "user_name": user_name,
            "user_id": user["UserId"],
            "arn": user["Arn"],
            "path": user.get("Path", "/"),
            "create_date": str(user.get("CreateDate", "")),
            "password_last_used": str(user.get("PasswordLastUsed", "")),
        }

        # Access keys
        try:
            keys = paginate(client, "list_access_keys", "AccessKeyMetadata", UserName=user_name)
            access_keys = []
            for key in keys:
                key_info: dict[str, Any] = {
                    "access_key_id": key["AccessKeyId"],
                    "status": key["Status"],
                    "create_date": str(key.get("CreateDate", "")),
                }
                try:
                    last_used = client.get_access_key_last_used(AccessKeyId=key["AccessKeyId"])
                    lu = last_used.get("AccessKeyLastUsed", {})
                    key_info["last_used_date"] = str(lu.get("LastUsedDate", ""))
                    key_info["last_used_service"] = lu.get("ServiceName", "")
                    key_info["last_used_region"] = lu.get("Region", "")
                except ClientError:
                    pass
                access_keys.append(key_info)
            config["access_keys"] = access_keys
        except ClientError as exc:
            self.logger.warning("iam_list_access_keys_failed", user=user_name, error=str(exc))

        # MFA devices
        try:
            mfa_devices = paginate(client, "list_mfa_devices", "MFADevices", UserName=user_name)
            config["mfa_devices"] = [
                {
                    "serial_number": d["SerialNumber"],
                    "enable_date": str(d.get("EnableDate", "")),
                }
                for d in mfa_devices
            ]
            config["mfa_enabled"] = len(mfa_devices) > 0
        except ClientError as exc:
            self.logger.warning("iam_list_mfa_failed", user=user_name, error=str(exc))

        # Login profile (console access)
        try:
            profile = client.get_login_profile(UserName=user_name)
            lp = profile.get("LoginProfile", {})
            config["login_profile"] = {
                "exists": True,
                "create_date": str(lp.get("CreateDate", "")),
                "password_reset_required": lp.get("PasswordResetRequired", False),
            }
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                config["login_profile"] = {"exists": False}
            else:
                self.logger.warning("iam_login_profile_failed", user=user_name, error=str(exc))

        # Inline policies
        try:
            inline_names = paginate(
                client, "list_user_policies", "PolicyNames", UserName=user_name
            )
            inline_policies = []
            for policy_name in inline_names:
                try:
                    resp = client.get_user_policy(UserName=user_name, PolicyName=policy_name)
                    doc = resp.get("PolicyDocument", {})
                    if isinstance(doc, str):
                        doc = json.loads(urllib.parse.unquote(doc))
                    inline_policies.append({"policy_name": policy_name, "policy_document": doc})
                except ClientError:
                    inline_policies.append({"policy_name": policy_name, "policy_document": None})
            config["inline_policies"] = inline_policies
        except ClientError as exc:
            self.logger.warning("iam_inline_policies_failed", user=user_name, error=str(exc))

        # Attached managed policies
        try:
            attached = paginate(
                client, "list_attached_user_policies", "AttachedPolicies", UserName=user_name
            )
            config["attached_policies"] = [
                {"policy_name": p["PolicyName"], "policy_arn": p["PolicyArn"]} for p in attached
            ]
        except ClientError as exc:
            self.logger.warning("iam_attached_policies_failed", user=user_name, error=str(exc))

        # Groups
        try:
            groups = paginate(client, "list_groups_for_user", "Groups", UserName=user_name)
            config["groups"] = [g["GroupName"] for g in groups]
        except ClientError as exc:
            self.logger.warning("iam_user_groups_failed", user=user_name, error=str(exc))

        return config

    # ------------------------------------------------------------------
    # Roles
    # ------------------------------------------------------------------

    def _collect_roles(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            roles = paginate(client, "list_roles", "Roles")
        except ClientError as exc:
            self.logger.warning("iam_list_roles_failed", error=str(exc))
            return resources

        for role in roles:
            role_name = role["RoleName"]
            try:
                config = self._enrich_role(client, role)
                resources.append(
                    self._build_resource(
                        region=region,
                        resource_type="role",
                        resource_id=role["Arn"],
                        resource_name=role_name,
                        configuration=config,
                        tags=self._parse_tags(role.get("Tags")),
                    )
                )
            except ClientError as exc:
                self.logger.warning("iam_role_enrich_failed", role=role_name, error=str(exc))
        return resources

    def _enrich_role(self, client: Any, role: dict) -> dict[str, Any]:
        role_name = role["RoleName"]

        # Trust policy (AssumeRolePolicyDocument) is already included.
        trust_policy = role.get("AssumeRolePolicyDocument", {})
        if isinstance(trust_policy, str):
            trust_policy = json.loads(urllib.parse.unquote(trust_policy))

        config: dict[str, Any] = {
            "role_name": role_name,
            "role_id": role["RoleId"],
            "arn": role["Arn"],
            "path": role.get("Path", "/"),
            "create_date": str(role.get("CreateDate", "")),
            "max_session_duration": role.get("MaxSessionDuration", 3600),
            "assume_role_policy_document": trust_policy,
            "description": role.get("Description", ""),
        }

        # Inline policies
        try:
            inline_names = paginate(
                client, "list_role_policies", "PolicyNames", RoleName=role_name
            )
            inline_policies = []
            for policy_name in inline_names:
                try:
                    resp = client.get_role_policy(RoleName=role_name, PolicyName=policy_name)
                    doc = resp.get("PolicyDocument", {})
                    if isinstance(doc, str):
                        doc = json.loads(urllib.parse.unquote(doc))
                    inline_policies.append({"policy_name": policy_name, "policy_document": doc})
                except ClientError:
                    inline_policies.append({"policy_name": policy_name, "policy_document": None})
            config["inline_policies"] = inline_policies
        except ClientError as exc:
            self.logger.warning("iam_role_inline_policies_failed", role=role_name, error=str(exc))

        # Attached managed policies
        try:
            attached = paginate(
                client, "list_attached_role_policies", "AttachedPolicies", RoleName=role_name
            )
            config["attached_policies"] = [
                {"policy_name": p["PolicyName"], "policy_arn": p["PolicyArn"]} for p in attached
            ]
        except ClientError as exc:
            self.logger.warning("iam_role_attached_policies_failed", role=role_name, error=str(exc))

        return config

    # ------------------------------------------------------------------
    # Customer-managed policies
    # ------------------------------------------------------------------

    def _collect_policies(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            policies = paginate(client, "list_policies", "Policies", Scope="Local")
        except ClientError as exc:
            self.logger.warning("iam_list_policies_failed", error=str(exc))
            return resources

        for policy in policies:
            policy_arn = policy["Arn"]
            policy_name = policy["PolicyName"]
            try:
                config: dict[str, Any] = {
                    "policy_name": policy_name,
                    "policy_id": policy["PolicyId"],
                    "arn": policy_arn,
                    "path": policy.get("Path", "/"),
                    "default_version_id": policy.get("DefaultVersionId", "v1"),
                    "attachment_count": policy.get("AttachmentCount", 0),
                    "permissions_boundary_usage_count": policy.get(
                        "PermissionsBoundaryUsageCount", 0
                    ),
                    "is_attachable": policy.get("IsAttachable", True),
                    "create_date": str(policy.get("CreateDate", "")),
                    "update_date": str(policy.get("UpdateDate", "")),
                }

                # Retrieve the default policy version document
                try:
                    version_id = policy.get("DefaultVersionId", "v1")
                    version = client.get_policy_version(
                        PolicyArn=policy_arn, VersionId=version_id
                    )
                    doc = version.get("PolicyVersion", {}).get("Document", {})
                    if isinstance(doc, str):
                        doc = json.loads(urllib.parse.unquote(doc))
                    config["policy_document"] = doc
                except ClientError as exc:
                    self.logger.warning(
                        "iam_policy_version_failed", policy=policy_name, error=str(exc)
                    )

                resources.append(
                    self._build_resource(
                        region=region,
                        resource_type="policy",
                        resource_id=policy_arn,
                        resource_name=policy_name,
                        configuration=config,
                    )
                )
            except ClientError as exc:
                self.logger.warning("iam_policy_enrich_failed", policy=policy_name, error=str(exc))
        return resources

    # ------------------------------------------------------------------
    # Groups
    # ------------------------------------------------------------------

    def _collect_groups(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            groups = paginate(client, "list_groups", "Groups")
        except ClientError as exc:
            self.logger.warning("iam_list_groups_failed", error=str(exc))
            return resources

        for group in groups:
            group_name = group["GroupName"]
            try:
                config: dict[str, Any] = {
                    "group_name": group_name,
                    "group_id": group["GroupId"],
                    "arn": group["Arn"],
                    "path": group.get("Path", "/"),
                    "create_date": str(group.get("CreateDate", "")),
                }

                # Attached policies
                try:
                    attached = paginate(
                        client,
                        "list_attached_group_policies",
                        "AttachedPolicies",
                        GroupName=group_name,
                    )
                    config["attached_policies"] = [
                        {"policy_name": p["PolicyName"], "policy_arn": p["PolicyArn"]}
                        for p in attached
                    ]
                except ClientError as exc:
                    self.logger.warning(
                        "iam_group_attached_policies_failed", group=group_name, error=str(exc)
                    )

                # Inline policies
                try:
                    inline_names = paginate(
                        client, "list_group_policies", "PolicyNames", GroupName=group_name
                    )
                    inline_policies = []
                    for policy_name in inline_names:
                        try:
                            resp = client.get_group_policy(
                                GroupName=group_name, PolicyName=policy_name
                            )
                            doc = resp.get("PolicyDocument", {})
                            if isinstance(doc, str):
                                doc = json.loads(urllib.parse.unquote(doc))
                            inline_policies.append(
                                {"policy_name": policy_name, "policy_document": doc}
                            )
                        except ClientError:
                            inline_policies.append(
                                {"policy_name": policy_name, "policy_document": None}
                            )
                    config["inline_policies"] = inline_policies
                except ClientError as exc:
                    self.logger.warning(
                        "iam_group_inline_policies_failed", group=group_name, error=str(exc)
                    )

                # Group members
                try:
                    members = paginate(
                        client, "get_group", "Users", GroupName=group_name
                    )
                    config["members"] = [m["UserName"] for m in members]
                except ClientError as exc:
                    self.logger.warning(
                        "iam_group_members_failed", group=group_name, error=str(exc)
                    )

                resources.append(
                    self._build_resource(
                        region=region,
                        resource_type="group",
                        resource_id=group["Arn"],
                        resource_name=group_name,
                        configuration=config,
                    )
                )
            except ClientError as exc:
                self.logger.warning("iam_group_enrich_failed", group=group_name, error=str(exc))
        return resources

    # ------------------------------------------------------------------
    # Password policy
    # ------------------------------------------------------------------

    def _collect_password_policy(self, client: Any, region: str) -> list[Resource]:
        try:
            resp = client.get_account_password_policy()
            policy = resp.get("PasswordPolicy", {})
            config: dict[str, Any] = {
                "minimum_password_length": policy.get("MinimumPasswordLength", 0),
                "require_symbols": policy.get("RequireSymbols", False),
                "require_numbers": policy.get("RequireNumbers", False),
                "require_uppercase_characters": policy.get("RequireUppercaseCharacters", False),
                "require_lowercase_characters": policy.get("RequireLowercaseCharacters", False),
                "allow_users_to_change_password": policy.get(
                    "AllowUsersToChangePassword", False
                ),
                "expire_passwords": policy.get("ExpirePasswords", False),
                "max_password_age": policy.get("MaxPasswordAge", 0),
                "password_reuse_prevention": policy.get("PasswordReusePrevention", 0),
                "hard_expiry": policy.get("HardExpiry", False),
            }
            return [
                self._build_resource(
                    region=region,
                    resource_type="password_policy",
                    resource_id=f"arn:aws:iam::{self.account_id}:password-policy",
                    resource_name="account-password-policy",
                    configuration=config,
                )
            ]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                # No custom password policy -- report that as a finding-worthy config
                return [
                    self._build_resource(
                        region=region,
                        resource_type="password_policy",
                        resource_id=f"arn:aws:iam::{self.account_id}:password-policy",
                        resource_name="account-password-policy",
                        configuration={"exists": False},
                    )
                ]
            self.logger.warning("iam_password_policy_failed", error=str(exc))
            return []
