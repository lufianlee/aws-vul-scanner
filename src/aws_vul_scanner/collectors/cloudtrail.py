"""CloudTrail resource collector -- regional service.

Collects trails with status, S3 bucket configuration, log file validation,
event selectors, and multi-region settings.
"""

from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError

from aws_vul_scanner.collectors import register_collector
from aws_vul_scanner.collectors.base import BaseCollector
from aws_vul_scanner.models import Resource


@register_collector
class CloudTrailCollector(BaseCollector):
    service_name = "cloudtrail"

    def collect(self) -> list[Resource]:
        resources: list[Resource] = []
        # CloudTrail's DescribeTrails returns all trails visible from the
        # current region (including multi-region trails), so we query once per
        # configured region but de-duplicate by trail ARN.
        seen_arns: set[str] = set()

        for region in self.regions:
            try:
                client = self._get_client("cloudtrail", region=region)
                region_resources = self._collect_trails(client, region, seen_arns)
                resources.extend(region_resources)
            except ClientError as exc:
                self.logger.warning(
                    "cloudtrail_region_failed", region=region, error=str(exc)
                )

        self.logger.info(
            "cloudtrail_collection_complete", resource_count=len(resources)
        )
        return resources

    # ------------------------------------------------------------------
    # Trails
    # ------------------------------------------------------------------

    def _collect_trails(
        self, client: Any, region: str, seen_arns: set[str]
    ) -> list[Resource]:
        resources: list[Resource] = []
        try:
            resp = client.describe_trails(includeShadowTrails=False)
            trails = resp.get("trailList", [])
        except ClientError as exc:
            self.logger.warning(
                "cloudtrail_describe_trails_failed", region=region, error=str(exc)
            )
            return resources

        for trail in trails:
            trail_arn = trail.get("TrailARN", "")
            if trail_arn in seen_arns:
                continue
            seen_arns.add(trail_arn)

            trail_name = trail.get("Name", "")
            try:
                config = self._enrich_trail(client, trail)
                tags = self._get_trail_tags(client, trail_arn)

                resources.append(
                    self._build_resource(
                        region=trail.get("HomeRegion", region),
                        resource_type="trail",
                        resource_id=trail_arn,
                        resource_name=trail_name,
                        configuration=config,
                        tags=tags,
                    )
                )
            except ClientError as exc:
                self.logger.warning(
                    "cloudtrail_trail_enrich_failed",
                    trail=trail_name,
                    error=str(exc),
                )
        return resources

    def _enrich_trail(self, client: Any, trail: dict) -> dict[str, Any]:
        trail_arn = trail.get("TrailARN", "")
        trail_name = trail.get("Name", "")

        config: dict[str, Any] = {
            "trail_name": trail_name,
            "trail_arn": trail_arn,
            "home_region": trail.get("HomeRegion", ""),
            "s3_bucket_name": trail.get("S3BucketName", ""),
            "s3_key_prefix": trail.get("S3KeyPrefix", ""),
            "sns_topic_name": trail.get("SnsTopicName", ""),
            "sns_topic_arn": trail.get("SnsTopicARN", ""),
            "include_global_service_events": trail.get(
                "IncludeGlobalServiceEvents", False
            ),
            "is_multi_region_trail": trail.get("IsMultiRegionTrail", False),
            "has_custom_event_selectors": trail.get("HasCustomEventSelectors", False),
            "has_insight_selectors": trail.get("HasInsightSelectors", False),
            "is_organization_trail": trail.get("IsOrganizationTrail", False),
            "log_file_validation_enabled": trail.get(
                "LogFileValidationEnabled", False
            ),
            "cloud_watch_logs_log_group_arn": trail.get(
                "CloudWatchLogsLogGroupArn", ""
            ),
            "cloud_watch_logs_role_arn": trail.get("CloudWatchLogsRoleArn", ""),
            "kms_key_id": trail.get("KmsKeyId", ""),
        }

        # Trail status (is it currently logging?)
        try:
            status = client.get_trail_status(Name=trail_arn)
            config["status"] = {
                "is_logging": status.get("IsLogging", False),
                "latest_delivery_time": str(status.get("LatestDeliveryTime", "")),
                "latest_notification_time": str(
                    status.get("LatestNotificationTime", "")
                ),
                "start_logging_time": str(status.get("StartLoggingTime", "")),
                "stop_logging_time": str(status.get("StopLoggingTime", "")),
                "latest_cloud_watch_logs_delivery_time": str(
                    status.get("LatestCloudWatchLogsDeliveryTime", "")
                ),
                "latest_delivery_error": status.get("LatestDeliveryError", ""),
                "latest_notification_error": status.get(
                    "LatestNotificationError", ""
                ),
                "latest_digest_delivery_time": str(
                    status.get("LatestDigestDeliveryTime", "")
                ),
                "latest_digest_delivery_error": status.get(
                    "LatestDigestDeliveryError", ""
                ),
            }
        except ClientError as exc:
            self.logger.warning(
                "cloudtrail_get_status_failed", trail=trail_name, error=str(exc)
            )

        # Event selectors
        try:
            es_resp = client.get_event_selectors(TrailName=trail_arn)
            config["event_selectors"] = es_resp.get("EventSelectors", [])
            config["advanced_event_selectors"] = es_resp.get(
                "AdvancedEventSelectors", []
            )
        except ClientError as exc:
            self.logger.warning(
                "cloudtrail_event_selectors_failed",
                trail=trail_name,
                error=str(exc),
            )

        # Insight selectors
        try:
            is_resp = client.get_insight_selectors(TrailName=trail_arn)
            config["insight_selectors"] = is_resp.get("InsightSelectors", [])
        except ClientError as exc:
            # InsightNotEnabledException is expected when insights are off.
            code = exc.response["Error"]["Code"]
            if code == "InsightNotEnabledException":
                config["insight_selectors"] = []
            else:
                self.logger.warning(
                    "cloudtrail_insight_selectors_failed",
                    trail=trail_name,
                    error=str(exc),
                )

        return config

    def _get_trail_tags(self, client: Any, trail_arn: str) -> dict[str, str]:
        if not trail_arn:
            return {}
        try:
            resp = client.list_tags(ResourceIdList=[trail_arn])
            for resource_tag in resp.get("ResourceTagList", []):
                if resource_tag.get("ResourceId") == trail_arn:
                    return self._parse_tags(resource_tag.get("TagsList", []))
            return {}
        except ClientError:
            return {}
