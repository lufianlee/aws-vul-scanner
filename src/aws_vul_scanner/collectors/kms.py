"""KMS resource collector -- regional service.

Collects KMS keys with key policy, rotation status, key state, and
description for vulnerability analysis.
"""

from __future__ import annotations

import json
from typing import Any

from botocore.exceptions import ClientError

from aws_vul_scanner.collectors import register_collector
from aws_vul_scanner.collectors.base import BaseCollector
from aws_vul_scanner.models import Resource
from aws_vul_scanner.utils.pagination import paginate


@register_collector
class KMSCollector(BaseCollector):
    service_name = "kms"

    def collect(self) -> list[Resource]:
        resources: list[Resource] = []
        for region in self.regions:
            try:
                client = self._get_client("kms", region=region)
                resources.extend(self._collect_keys(client, region))
            except ClientError as exc:
                self.logger.warning("kms_region_failed", region=region, error=str(exc))

        self.logger.info("kms_collection_complete", resource_count=len(resources))
        return resources

    # ------------------------------------------------------------------
    # Keys
    # ------------------------------------------------------------------

    def _collect_keys(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            keys = paginate(client, "list_keys", "Keys")
        except ClientError as exc:
            self.logger.warning("kms_list_keys_failed", region=region, error=str(exc))
            return resources

        for key_entry in keys:
            key_id = key_entry["KeyId"]
            key_arn = key_entry.get("KeyArn", "")
            try:
                config = self._enrich_key(client, key_id)
                if config is None:
                    # AWS-managed key -- skip (not customer-actionable).
                    continue
                tags = self._get_key_tags(client, key_id)

                resources.append(
                    self._build_resource(
                        region=region,
                        resource_type="key",
                        resource_id=key_arn or key_id,
                        resource_name=config.get("description", ""),
                        configuration=config,
                        tags=tags,
                    )
                )
            except ClientError as exc:
                self.logger.warning(
                    "kms_key_enrich_failed", key_id=key_id, error=str(exc)
                )
        return resources

    def _enrich_key(self, client: Any, key_id: str) -> dict[str, Any] | None:
        """Return enriched key config, or None if the key should be skipped."""
        try:
            resp = client.describe_key(KeyId=key_id)
        except ClientError as exc:
            self.logger.warning("kms_describe_key_failed", key_id=key_id, error=str(exc))
            return None

        meta = resp.get("KeyMetadata", {})

        # Skip AWS-managed keys (key manager == AWS) -- they cannot be
        # reconfigured by the customer and would add noise.
        if meta.get("KeyManager") == "AWS":
            return None

        config: dict[str, Any] = {
            "key_id": meta.get("KeyId", ""),
            "key_arn": meta.get("Arn", ""),
            "description": meta.get("Description", ""),
            "key_state": meta.get("KeyState", ""),
            "key_usage": meta.get("KeyUsage", ""),
            "key_spec": meta.get("KeySpec", ""),
            "key_manager": meta.get("KeyManager", ""),
            "customer_master_key_spec": meta.get("CustomerMasterKeySpec", ""),
            "encryption_algorithms": meta.get("EncryptionAlgorithms", []),
            "signing_algorithms": meta.get("SigningAlgorithms", []),
            "multi_region": meta.get("MultiRegion", False),
            "multi_region_configuration": meta.get("MultiRegionConfiguration", {}),
            "origin": meta.get("Origin", ""),
            "creation_date": str(meta.get("CreationDate", "")),
            "enabled": meta.get("Enabled", False),
            "expiration_model": meta.get("ExpirationModel", ""),
            "deletion_date": str(meta.get("DeletionDate", "")),
            "valid_to": str(meta.get("ValidTo", "")),
        }

        # Key rotation status
        try:
            rot = client.get_key_rotation_status(KeyId=key_id)
            config["key_rotation_enabled"] = rot.get("KeyRotationEnabled", False)
        except ClientError as exc:
            # Rotation status is not available for all key types
            # (e.g., asymmetric keys, EXTERNAL origin).
            code = exc.response["Error"]["Code"]
            if code in ("UnsupportedOperationException", "AccessDeniedException"):
                config["key_rotation_enabled"] = None
            else:
                self.logger.warning(
                    "kms_rotation_status_failed", key_id=key_id, error=str(exc)
                )

        # Key policy
        try:
            policy_resp = client.get_key_policy(KeyId=key_id, PolicyName="default")
            policy_str = policy_resp.get("Policy", "{}")
            config["key_policy"] = json.loads(policy_str)
        except ClientError as exc:
            self.logger.warning(
                "kms_key_policy_failed", key_id=key_id, error=str(exc)
            )

        # Grants (to identify cross-account usage)
        try:
            grants = paginate(client, "list_grants", "Grants", KeyId=key_id)
            config["grants"] = [
                {
                    "grant_id": g.get("GrantId", ""),
                    "grantee_principal": g.get("GranteePrincipal", ""),
                    "retiring_principal": g.get("RetiringPrincipal", ""),
                    "issuing_account": g.get("IssuingAccount", ""),
                    "operations": g.get("Operations", []),
                    "constraints": g.get("Constraints", {}),
                    "creation_date": str(g.get("CreationDate", "")),
                }
                for g in grants
            ]
        except ClientError as exc:
            self.logger.warning(
                "kms_list_grants_failed", key_id=key_id, error=str(exc)
            )

        # Aliases
        try:
            aliases = paginate(
                client, "list_aliases", "Aliases", KeyId=key_id
            )
            config["aliases"] = [
                {
                    "alias_name": a.get("AliasName", ""),
                    "alias_arn": a.get("AliasArn", ""),
                }
                for a in aliases
            ]
        except ClientError as exc:
            self.logger.warning(
                "kms_list_aliases_failed", key_id=key_id, error=str(exc)
            )

        return config

    def _get_key_tags(self, client: Any, key_id: str) -> dict[str, str]:
        try:
            resp = client.list_resource_tags(KeyId=key_id)
            return self._parse_tags(resp.get("Tags", []))
        except ClientError:
            return {}
