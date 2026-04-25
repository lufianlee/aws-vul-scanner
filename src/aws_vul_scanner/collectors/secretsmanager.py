"""AWS Secrets Manager resource collector."""

from __future__ import annotations

from botocore.exceptions import ClientError

from aws_vul_scanner.collectors import register_collector
from aws_vul_scanner.collectors.base import BaseCollector
from aws_vul_scanner.models import Resource


@register_collector
class SecretsManagerCollector(BaseCollector):
    service_name = "secretsmanager"

    def collect(self) -> list[Resource]:
        resources: list[Resource] = []
        for region in self.regions:
            try:
                resources.extend(self._collect_secrets(region))
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_collect_secrets",
                    region=region,
                    error=str(exc),
                )
        return resources

    def _collect_secrets(self, region: str) -> list[Resource]:
        resources: list[Resource] = []
        client = self._get_client("secretsmanager", region)

        paginator = client.get_paginator("list_secrets")
        for page in paginator.paginate():
            for secret in page.get("SecretList", []):
                secret_arn = secret["ARN"]
                secret_name = secret.get("Name", "")

                configuration: dict = {
                    "arn": secret_arn,
                    "name": secret_name,
                    "description": secret.get("Description", ""),
                    "kms_key_id": secret.get("KmsKeyId", ""),
                    "rotation_enabled": secret.get("RotationEnabled", False),
                    "rotation_lambda_arn": secret.get("RotationLambdaARN", ""),
                    "rotation_rules": secret.get("RotationRules", {}),
                    "last_rotated_date": (
                        secret["LastRotatedDate"].isoformat()
                        if secret.get("LastRotatedDate")
                        else None
                    ),
                    "last_changed_date": (
                        secret["LastChangedDate"].isoformat()
                        if secret.get("LastChangedDate")
                        else None
                    ),
                    "last_accessed_date": (
                        secret["LastAccessedDate"].isoformat()
                        if secret.get("LastAccessedDate")
                        else None
                    ),
                    "created_date": (
                        secret["CreatedDate"].isoformat()
                        if secret.get("CreatedDate")
                        else None
                    ),
                    "owning_service": secret.get("OwningService", ""),
                    "primary_region": secret.get("PrimaryRegion", ""),
                    "replication_status": secret.get("ReplicationStatus", []),
                }

                # Fetch resource policy
                try:
                    policy_resp = client.get_resource_policy(SecretId=secret_arn)
                    configuration["resource_policy"] = policy_resp.get(
                        "ResourcePolicy", ""
                    )
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_get_secret_resource_policy",
                        secret=secret_name,
                        error=str(exc),
                    )
                    configuration["resource_policy"] = None

                # Fetch full secret metadata via describe
                try:
                    describe_resp = client.describe_secret(SecretId=secret_arn)
                    configuration["version_ids_to_stages"] = describe_resp.get(
                        "VersionIdsToStages", {}
                    )
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_describe_secret",
                        secret=secret_name,
                        error=str(exc),
                    )

                tags = self._parse_tags(secret.get("Tags"))

                resources.append(
                    self._build_resource(
                        region=region,
                        resource_type="secret",
                        resource_id=secret_arn,
                        resource_name=secret_name,
                        configuration=configuration,
                        tags=tags,
                    )
                )

        return resources
