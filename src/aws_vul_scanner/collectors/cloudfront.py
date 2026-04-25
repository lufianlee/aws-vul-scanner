"""AWS CloudFront resource collector (global service)."""

from __future__ import annotations

from botocore.exceptions import ClientError

from aws_vul_scanner.collectors import register_collector
from aws_vul_scanner.collectors.base import BaseCollector
from aws_vul_scanner.models import Resource


@register_collector
class CloudFrontCollector(BaseCollector):
    service_name = "cloudfront"

    @property
    def _is_global(self) -> bool:
        return True

    def collect(self) -> list[Resource]:
        resources: list[Resource] = []
        try:
            resources.extend(self._collect_distributions())
        except ClientError as exc:
            self.logger.warning(
                "failed_to_collect_cloudfront_distributions",
                error=str(exc),
            )
        return resources

    def _collect_distributions(self) -> list[Resource]:
        resources: list[Resource] = []
        client = self._get_client("cloudfront")

        paginator = client.get_paginator("list_distributions")
        for page in paginator.paginate():
            dist_list = page.get("DistributionList", {})
            for dist_summary in dist_list.get("Items", []):
                dist_id = dist_summary["Id"]

                # Get full distribution config
                try:
                    dist_resp = client.get_distribution(Id=dist_id)
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_get_distribution",
                        distribution_id=dist_id,
                        error=str(exc),
                    )
                    continue

                distribution = dist_resp.get("Distribution", {})
                dist_config = distribution.get("DistributionConfig", {})

                # Extract origins
                origins_config = dist_config.get("Origins", {})
                origins = []
                for origin in origins_config.get("Items", []):
                    origins.append({
                        "id": origin.get("Id", ""),
                        "domain_name": origin.get("DomainName", ""),
                        "origin_path": origin.get("OriginPath", ""),
                        "custom_headers": origin.get("CustomHeaders", {}),
                        "s3_origin_config": origin.get("S3OriginConfig", {}),
                        "custom_origin_config": origin.get("CustomOriginConfig", {}),
                        "origin_shield": origin.get("OriginShield", {}),
                        "origin_access_control_id": origin.get(
                            "OriginAccessControlId", ""
                        ),
                        "connection_attempts": origin.get("ConnectionAttempts", 3),
                        "connection_timeout": origin.get("ConnectionTimeout", 10),
                    })

                # Extract cache behaviors
                default_behavior = dist_config.get("DefaultCacheBehavior", {})
                cache_behaviors_config = dist_config.get("CacheBehaviors", {})
                cache_behaviors = []
                for behavior in cache_behaviors_config.get("Items", []):
                    cache_behaviors.append({
                        "path_pattern": behavior.get("PathPattern", ""),
                        "target_origin_id": behavior.get("TargetOriginId", ""),
                        "viewer_protocol_policy": behavior.get(
                            "ViewerProtocolPolicy", ""
                        ),
                        "allowed_methods": behavior.get("AllowedMethods", {}),
                        "cached_methods": behavior.get("CachedMethods", {}),
                        "compress": behavior.get("Compress", False),
                        "lambda_function_associations": behavior.get(
                            "LambdaFunctionAssociations", {}
                        ),
                        "function_associations": behavior.get(
                            "FunctionAssociations", {}
                        ),
                        "field_level_encryption_id": behavior.get(
                            "FieldLevelEncryptionId", ""
                        ),
                        "cache_policy_id": behavior.get("CachePolicyId", ""),
                        "origin_request_policy_id": behavior.get(
                            "OriginRequestPolicyId", ""
                        ),
                        "response_headers_policy_id": behavior.get(
                            "ResponseHeadersPolicyId", ""
                        ),
                    })

                viewer_cert = dist_config.get("ViewerCertificate", {})
                geo_restriction = dist_config.get("Restrictions", {}).get(
                    "GeoRestriction", {}
                )
                logging_config = dist_config.get("Logging", {})

                configuration = {
                    "arn": distribution.get("ARN", ""),
                    "id": dist_id,
                    "domain_name": distribution.get("DomainName", ""),
                    "status": distribution.get("Status", ""),
                    "last_modified_time": (
                        distribution["LastModifiedTime"].isoformat()
                        if distribution.get("LastModifiedTime")
                        else None
                    ),
                    "in_progress_invalidation_batches": distribution.get(
                        "InProgressInvalidationBatches", 0
                    ),
                    "aliases": dist_config.get("Aliases", {}).get("Items", []),
                    "origins": origins,
                    "origin_groups": dist_config.get("OriginGroups", {}),
                    "default_cache_behavior": {
                        "target_origin_id": default_behavior.get(
                            "TargetOriginId", ""
                        ),
                        "viewer_protocol_policy": default_behavior.get(
                            "ViewerProtocolPolicy", ""
                        ),
                        "allowed_methods": default_behavior.get(
                            "AllowedMethods", {}
                        ),
                        "compress": default_behavior.get("Compress", False),
                        "lambda_function_associations": default_behavior.get(
                            "LambdaFunctionAssociations", {}
                        ),
                        "function_associations": default_behavior.get(
                            "FunctionAssociations", {}
                        ),
                        "field_level_encryption_id": default_behavior.get(
                            "FieldLevelEncryptionId", ""
                        ),
                        "cache_policy_id": default_behavior.get(
                            "CachePolicyId", ""
                        ),
                        "origin_request_policy_id": default_behavior.get(
                            "OriginRequestPolicyId", ""
                        ),
                        "response_headers_policy_id": default_behavior.get(
                            "ResponseHeadersPolicyId", ""
                        ),
                    },
                    "cache_behaviors": cache_behaviors,
                    "custom_error_responses": dist_config.get(
                        "CustomErrorResponses", {}
                    ).get("Items", []),
                    "comment": dist_config.get("Comment", ""),
                    "price_class": dist_config.get("PriceClass", ""),
                    "enabled": dist_config.get("Enabled", False),
                    "viewer_certificate": {
                        "cloud_front_default_certificate": viewer_cert.get(
                            "CloudFrontDefaultCertificate", False
                        ),
                        "iam_certificate_id": viewer_cert.get(
                            "IAMCertificateId", ""
                        ),
                        "acm_certificate_arn": viewer_cert.get(
                            "ACMCertificateArn", ""
                        ),
                        "ssl_support_method": viewer_cert.get(
                            "SSLSupportMethod", ""
                        ),
                        "minimum_protocol_version": viewer_cert.get(
                            "MinimumProtocolVersion", ""
                        ),
                        "certificate": viewer_cert.get("Certificate", ""),
                        "certificate_source": viewer_cert.get(
                            "CertificateSource", ""
                        ),
                    },
                    "geo_restriction": {
                        "restriction_type": geo_restriction.get(
                            "RestrictionType", "none"
                        ),
                        "items": geo_restriction.get("Items", []),
                    },
                    "web_acl_id": dist_config.get("WebACLId", ""),
                    "http_version": dist_config.get("HttpVersion", ""),
                    "is_ipv6_enabled": dist_config.get("IsIPV6Enabled", False),
                    "logging": {
                        "enabled": logging_config.get("Enabled", False),
                        "include_cookies": logging_config.get(
                            "IncludeCookies", False
                        ),
                        "bucket": logging_config.get("Bucket", ""),
                        "prefix": logging_config.get("Prefix", ""),
                    },
                    "default_root_object": dist_config.get(
                        "DefaultRootObject", ""
                    ),
                }

                # Get tags
                tags: dict[str, str] = {}
                try:
                    tag_resp = client.list_tags_for_resource(
                        Resource=distribution.get("ARN", "")
                    )
                    tag_items = (
                        tag_resp.get("Tags", {}).get("Items", [])
                    )
                    tags = {
                        t["Key"]: t.get("Value", "")
                        for t in tag_items
                        if "Key" in t
                    }
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_get_distribution_tags",
                        distribution_id=dist_id,
                        error=str(exc),
                    )

                resources.append(
                    self._build_resource(
                        region="global",
                        resource_type="distribution",
                        resource_id=distribution.get("ARN", dist_id),
                        resource_name=dist_config.get("Comment", dist_id),
                        configuration=configuration,
                        tags=tags,
                    )
                )

        return resources
