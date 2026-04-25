"""S3 resource collector.

Bucket listing is global, but individual bucket configuration APIs are
regional (the request must go to the bucket's location-constrained region).
"""

from __future__ import annotations

import json
from typing import Any

from botocore.exceptions import ClientError

from aws_vul_scanner.collectors import register_collector
from aws_vul_scanner.collectors.base import BaseCollector
from aws_vul_scanner.models import Resource


@register_collector
class S3Collector(BaseCollector):
    service_name = "s3"

    @property
    def _is_global(self) -> bool:
        # Bucket listing is global; per-bucket config is fetched regionally.
        return True

    def collect(self) -> list[Resource]:
        resources: list[Resource] = []
        client = self._get_client("s3")

        try:
            resp = client.list_buckets()
            buckets = resp.get("Buckets", [])
        except ClientError as exc:
            self.logger.warning("s3_list_buckets_failed", error=str(exc))
            return resources

        for bucket in buckets:
            bucket_name = bucket.get("Name") or bucket.get("BucketName", "")
            try:
                # Determine bucket region so config calls route correctly.
                bucket_region = self._get_bucket_region(client, bucket_name)
                regional_client = (
                    self._get_client("s3", region=bucket_region)
                    if bucket_region
                    else client
                )

                config = self._enrich_bucket(regional_client, bucket_name, bucket)
                tags = self._get_bucket_tags(regional_client, bucket_name)

                resources.append(
                    self._build_resource(
                        region=bucket_region or "us-east-1",
                        resource_type="bucket",
                        resource_id=f"arn:aws:s3:::{bucket_name}",
                        resource_name=bucket_name,
                        configuration=config,
                        tags=tags,
                    )
                )
            except ClientError as exc:
                self.logger.warning(
                    "s3_bucket_enrich_failed", bucket=bucket_name, error=str(exc)
                )

        self.logger.info("s3_collection_complete", resource_count=len(resources))
        return resources

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _get_bucket_region(self, client: Any, bucket_name: str) -> str:
        try:
            loc = client.get_bucket_location(Bucket=bucket_name)
            # LocationConstraint is None for us-east-1
            return loc.get("LocationConstraint") or "us-east-1"
        except ClientError as exc:
            self.logger.warning(
                "s3_get_bucket_location_failed", bucket=bucket_name, error=str(exc)
            )
            return "us-east-1"

    def _get_bucket_tags(self, client: Any, bucket_name: str) -> dict[str, str]:
        try:
            resp = client.get_bucket_tagging(Bucket=bucket_name)
            return self._parse_tags(resp.get("TagSet", []))
        except ClientError:
            return {}

    def _enrich_bucket(
        self, client: Any, bucket_name: str, bucket: dict
    ) -> dict[str, Any]:
        config: dict[str, Any] = {
            "bucket_name": bucket_name,
            "creation_date": str(bucket.get("CreationDate", "")),
        }

        # Bucket policy
        try:
            resp = client.get_bucket_policy(Bucket=bucket_name)
            policy_str = resp.get("Policy", "{}")
            config["policy"] = json.loads(policy_str)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucketPolicy":
                config["policy"] = None
            else:
                self.logger.warning(
                    "s3_bucket_policy_failed", bucket=bucket_name, error=str(exc)
                )

        # ACL
        try:
            acl = client.get_bucket_acl(Bucket=bucket_name)
            config["acl"] = {
                "owner": acl.get("Owner", {}),
                "grants": acl.get("Grants", []),
            }
        except ClientError as exc:
            self.logger.warning("s3_bucket_acl_failed", bucket=bucket_name, error=str(exc))

        # Encryption
        try:
            enc = client.get_bucket_encryption(Bucket=bucket_name)
            config["encryption"] = enc.get("ServerSideEncryptionConfiguration", {})
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ServerSideEncryptionConfigurationNotFoundError":
                config["encryption"] = None
            else:
                self.logger.warning(
                    "s3_bucket_encryption_failed", bucket=bucket_name, error=str(exc)
                )

        # Versioning
        try:
            ver = client.get_bucket_versioning(Bucket=bucket_name)
            config["versioning"] = {
                "status": ver.get("Status", "Disabled"),
                "mfa_delete": ver.get("MFADelete", "Disabled"),
            }
        except ClientError as exc:
            self.logger.warning(
                "s3_bucket_versioning_failed", bucket=bucket_name, error=str(exc)
            )

        # Public access block
        try:
            pab = client.get_public_access_block(Bucket=bucket_name)
            config["public_access_block"] = pab.get(
                "PublicAccessBlockConfiguration", {}
            )
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchPublicAccessBlockConfiguration":
                config["public_access_block"] = None
            else:
                self.logger.warning(
                    "s3_public_access_block_failed", bucket=bucket_name, error=str(exc)
                )

        # Logging
        try:
            log_resp = client.get_bucket_logging(Bucket=bucket_name)
            config["logging"] = log_resp.get("LoggingEnabled", None)
        except ClientError as exc:
            self.logger.warning(
                "s3_bucket_logging_failed", bucket=bucket_name, error=str(exc)
            )

        # Lifecycle
        try:
            lc = client.get_bucket_lifecycle_configuration(Bucket=bucket_name)
            config["lifecycle_rules"] = lc.get("Rules", [])
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchLifecycleConfiguration":
                config["lifecycle_rules"] = []
            else:
                self.logger.warning(
                    "s3_lifecycle_failed", bucket=bucket_name, error=str(exc)
                )

        # CORS
        try:
            cors = client.get_bucket_cors(Bucket=bucket_name)
            config["cors_rules"] = cors.get("CORSRules", [])
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchCORSConfiguration":
                config["cors_rules"] = []
            else:
                self.logger.warning(
                    "s3_cors_failed", bucket=bucket_name, error=str(exc)
                )

        # Website configuration
        try:
            ws = client.get_bucket_website(Bucket=bucket_name)
            config["website_configuration"] = {
                "index_document": ws.get("IndexDocument", {}),
                "error_document": ws.get("ErrorDocument", {}),
                "redirect_all_requests_to": ws.get("RedirectAllRequestsTo", {}),
                "routing_rules": ws.get("RoutingRules", []),
            }
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchWebsiteConfiguration":
                config["website_configuration"] = None
            else:
                self.logger.warning(
                    "s3_website_failed", bucket=bucket_name, error=str(exc)
                )

        return config
