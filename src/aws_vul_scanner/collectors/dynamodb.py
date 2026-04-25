"""AWS DynamoDB resource collector."""

from __future__ import annotations

from botocore.exceptions import ClientError

from aws_vul_scanner.collectors import register_collector
from aws_vul_scanner.collectors.base import BaseCollector
from aws_vul_scanner.models import Resource


@register_collector
class DynamoDBCollector(BaseCollector):
    service_name = "dynamodb"

    def collect(self) -> list[Resource]:
        resources: list[Resource] = []
        for region in self.regions:
            try:
                resources.extend(self._collect_tables(region))
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_collect_dynamodb_tables",
                    region=region,
                    error=str(exc),
                )
        return resources

    def _collect_tables(self, region: str) -> list[Resource]:
        resources: list[Resource] = []
        client = self._get_client("dynamodb", region)

        table_names: list[str] = []
        paginator = client.get_paginator("list_tables")
        for page in paginator.paginate():
            table_names.extend(page.get("TableNames", []))

        for table_name in table_names:
            try:
                desc_resp = client.describe_table(TableName=table_name)
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_describe_table",
                    table=table_name,
                    region=region,
                    error=str(exc),
                )
                continue

            table = desc_resp.get("Table", {})
            table_arn = table.get("TableArn", "")

            configuration: dict = {
                "arn": table_arn,
                "name": table_name,
                "status": table.get("TableStatus", ""),
                "creation_date_time": (
                    table["CreationDateTime"].isoformat()
                    if table.get("CreationDateTime")
                    else None
                ),
                "key_schema": table.get("KeySchema", []),
                "attribute_definitions": table.get("AttributeDefinitions", []),
                "provisioned_throughput": table.get("ProvisionedThroughput", {}),
                "billing_mode_summary": table.get("BillingModeSummary", {}),
                "table_size_bytes": table.get("TableSizeBytes", 0),
                "item_count": table.get("ItemCount", 0),
                "table_id": table.get("TableId", ""),
                "local_secondary_indexes": table.get(
                    "LocalSecondaryIndexes", []
                ),
                "global_secondary_indexes": table.get(
                    "GlobalSecondaryIndexes", []
                ),
                "stream_specification": table.get("StreamSpecification", {}),
                "latest_stream_arn": table.get("LatestStreamArn", ""),
                "latest_stream_label": table.get("LatestStreamLabel", ""),
                "restore_summary": table.get("RestoreSummary", {}),
                "sse_description": table.get("SSEDescription", {}),
                "archival_summary": table.get("ArchivalSummary", {}),
                "table_class_summary": table.get("TableClassSummary", {}),
                "deletion_protection_enabled": table.get(
                    "DeletionProtectionEnabled", False
                ),
                "replicas": table.get("Replicas", []),
                "global_table_version": table.get("GlobalTableVersion", ""),
            }

            # Get continuous backups / PITR status
            try:
                backup_resp = client.describe_continuous_backups(
                    TableName=table_name
                )
                continuous_backups = backup_resp.get(
                    "ContinuousBackupsDescription", {}
                )
                configuration["continuous_backups_status"] = continuous_backups.get(
                    "ContinuousBackupsStatus", ""
                )
                pitr_desc = continuous_backups.get(
                    "PointInTimeRecoveryDescription", {}
                )
                configuration["point_in_time_recovery"] = {
                    "status": pitr_desc.get("PointInTimeRecoveryStatus", ""),
                    "earliest_restorable_date_time": (
                        pitr_desc["EarliestRestorableDateTime"].isoformat()
                        if pitr_desc.get("EarliestRestorableDateTime")
                        else None
                    ),
                    "latest_restorable_date_time": (
                        pitr_desc["LatestRestorableDateTime"].isoformat()
                        if pitr_desc.get("LatestRestorableDateTime")
                        else None
                    ),
                }
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_describe_continuous_backups",
                    table=table_name,
                    error=str(exc),
                )
                configuration["continuous_backups_status"] = None
                configuration["point_in_time_recovery"] = None

            # Get TTL settings
            try:
                ttl_resp = client.describe_time_to_live(TableName=table_name)
                ttl_desc = ttl_resp.get("TimeToLiveDescription", {})
                configuration["ttl"] = {
                    "status": ttl_desc.get("TimeToLiveStatus", ""),
                    "attribute_name": ttl_desc.get("AttributeName", ""),
                }
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_describe_ttl",
                    table=table_name,
                    error=str(exc),
                )
                configuration["ttl"] = None

            # Get tags
            tags: dict[str, str] = {}
            try:
                tag_resp = client.list_tags_of_resource(ResourceArn=table_arn)
                tags = self._parse_tags(tag_resp.get("Tags", []))
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_get_table_tags",
                    table=table_name,
                    error=str(exc),
                )

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="table",
                    resource_id=table_arn,
                    resource_name=table_name,
                    configuration=configuration,
                    tags=tags,
                )
            )

        return resources
