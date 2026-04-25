"""RDS resource collector -- regional service.

Collects DB instances, DB clusters, DB snapshots, and DB cluster snapshots
with full configuration details for LLM vulnerability analysis.
"""

from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError

from aws_vul_scanner.collectors import register_collector
from aws_vul_scanner.collectors.base import BaseCollector
from aws_vul_scanner.models import Resource
from aws_vul_scanner.utils.pagination import paginate


@register_collector
class RDSCollector(BaseCollector):
    service_name = "rds"

    def collect(self) -> list[Resource]:
        resources: list[Resource] = []
        for region in self.regions:
            try:
                client = self._get_client("rds", region=region)
                resources.extend(self._collect_db_instances(client, region))
                resources.extend(self._collect_db_clusters(client, region))
                resources.extend(self._collect_db_snapshots(client, region))
                resources.extend(self._collect_db_cluster_snapshots(client, region))
            except ClientError as exc:
                self.logger.warning("rds_region_failed", region=region, error=str(exc))

        self.logger.info("rds_collection_complete", resource_count=len(resources))
        return resources

    # ------------------------------------------------------------------
    # DB Instances
    # ------------------------------------------------------------------

    def _collect_db_instances(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            instances = paginate(client, "describe_db_instances", "DBInstances")
        except ClientError as exc:
            self.logger.warning(
                "rds_describe_db_instances_failed", region=region, error=str(exc)
            )
            return resources

        for db in instances:
            db_id = db["DBInstanceIdentifier"]
            tags = self._get_rds_tags(client, db.get("DBInstanceArn", ""))

            config: dict[str, Any] = {
                "db_instance_identifier": db_id,
                "db_instance_class": db.get("DBInstanceClass", ""),
                "engine": db.get("Engine", ""),
                "engine_version": db.get("EngineVersion", ""),
                "db_instance_status": db.get("DBInstanceStatus", ""),
                "master_username": db.get("MasterUsername", ""),
                "db_name": db.get("DBName", ""),
                "endpoint": db.get("Endpoint", {}),
                "allocated_storage": db.get("AllocatedStorage", 0),
                "instance_create_time": str(db.get("InstanceCreateTime", "")),
                "availability_zone": db.get("AvailabilityZone", ""),
                "multi_az": db.get("MultiAZ", False),
                "publicly_accessible": db.get("PubliclyAccessible", False),
                "storage_type": db.get("StorageType", ""),
                "storage_encrypted": db.get("StorageEncrypted", False),
                "kms_key_id": db.get("KmsKeyId", ""),
                "auto_minor_version_upgrade": db.get("AutoMinorVersionUpgrade", False),
                "deletion_protection": db.get("DeletionProtection", False),
                "iam_database_authentication_enabled": db.get(
                    "IAMDatabaseAuthenticationEnabled", False
                ),
                "performance_insights_enabled": db.get(
                    "PerformanceInsightsEnabled", False
                ),
                "monitoring_interval": db.get("MonitoringInterval", 0),
                "enhanced_monitoring_resource_arn": db.get(
                    "EnhancedMonitoringResourceArn", ""
                ),
                "copy_tags_to_snapshot": db.get("CopyTagsToSnapshot", False),
                "db_instance_arn": db.get("DBInstanceArn", ""),
                "ca_certificate_identifier": db.get("CACertificateIdentifier", ""),
            }

            # Backup configuration
            config["backup"] = {
                "backup_retention_period": db.get("BackupRetentionPeriod", 0),
                "preferred_backup_window": db.get("PreferredBackupWindow", ""),
                "latest_restorable_time": str(db.get("LatestRestorableTime", "")),
            }

            # VPC / network
            config["vpc_security_groups"] = [
                {
                    "vpc_security_group_id": sg.get("VpcSecurityGroupId", ""),
                    "status": sg.get("Status", ""),
                }
                for sg in db.get("VpcSecurityGroups", [])
            ]
            config["db_subnet_group"] = db.get("DBSubnetGroup", {})

            # Parameter / option groups
            config["db_parameter_groups"] = [
                {
                    "db_parameter_group_name": pg.get("DBParameterGroupName", ""),
                    "parameter_apply_status": pg.get("ParameterApplyStatus", ""),
                }
                for pg in db.get("DBParameterGroups", [])
            ]
            config["option_group_memberships"] = [
                {
                    "option_group_name": og.get("OptionGroupName", ""),
                    "status": og.get("Status", ""),
                }
                for og in db.get("OptionGroupMemberships", [])
            ]

            # CloudWatch logs exports
            config["enabled_cloudwatch_logs_exports"] = db.get(
                "EnabledCloudwatchLogsExports", []
            )

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="db_instance",
                    resource_id=db.get("DBInstanceArn", db_id),
                    resource_name=db_id,
                    configuration=config,
                    tags=tags,
                )
            )
        return resources

    # ------------------------------------------------------------------
    # DB Clusters
    # ------------------------------------------------------------------

    def _collect_db_clusters(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            clusters = paginate(client, "describe_db_clusters", "DBClusters")
        except ClientError as exc:
            self.logger.warning(
                "rds_describe_db_clusters_failed", region=region, error=str(exc)
            )
            return resources

        for cluster in clusters:
            cluster_id = cluster["DBClusterIdentifier"]
            tags = self._get_rds_tags(client, cluster.get("DBClusterArn", ""))

            config: dict[str, Any] = {
                "db_cluster_identifier": cluster_id,
                "db_cluster_arn": cluster.get("DBClusterArn", ""),
                "engine": cluster.get("Engine", ""),
                "engine_version": cluster.get("EngineVersion", ""),
                "engine_mode": cluster.get("EngineMode", ""),
                "status": cluster.get("Status", ""),
                "master_username": cluster.get("MasterUsername", ""),
                "database_name": cluster.get("DatabaseName", ""),
                "endpoint": cluster.get("Endpoint", ""),
                "reader_endpoint": cluster.get("ReaderEndpoint", ""),
                "port": cluster.get("Port", 0),
                "multi_az": cluster.get("MultiAZ", False),
                "storage_encrypted": cluster.get("StorageEncrypted", False),
                "kms_key_id": cluster.get("KmsKeyId", ""),
                "deletion_protection": cluster.get("DeletionProtection", False),
                "iam_database_authentication_enabled": cluster.get(
                    "IAMDatabaseAuthenticationEnabled", False
                ),
                "http_endpoint_enabled": cluster.get("HttpEndpointEnabled", False),
                "copy_tags_to_snapshot": cluster.get("CopyTagsToSnapshot", False),
                "auto_minor_version_upgrade": cluster.get(
                    "AutoMinorVersionUpgrade", False
                ),
                "backup_retention_period": cluster.get("BackupRetentionPeriod", 0),
                "preferred_backup_window": cluster.get("PreferredBackupWindow", ""),
                "enabled_cloudwatch_logs_exports": cluster.get(
                    "EnabledCloudwatchLogsExports", []
                ),
            }

            config["vpc_security_groups"] = [
                {
                    "vpc_security_group_id": sg.get("VpcSecurityGroupId", ""),
                    "status": sg.get("Status", ""),
                }
                for sg in cluster.get("VpcSecurityGroups", [])
            ]

            config["cluster_members"] = [
                {
                    "db_instance_identifier": m.get("DBInstanceIdentifier", ""),
                    "is_cluster_writer": m.get("IsClusterWriter", False),
                    "db_cluster_parameter_group_status": m.get(
                        "DBClusterParameterGroupStatus", ""
                    ),
                }
                for m in cluster.get("DBClusterMembers", [])
            ]

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="db_cluster",
                    resource_id=cluster.get("DBClusterArn", cluster_id),
                    resource_name=cluster_id,
                    configuration=config,
                    tags=tags,
                )
            )
        return resources

    # ------------------------------------------------------------------
    # DB Snapshots
    # ------------------------------------------------------------------

    def _collect_db_snapshots(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            snapshots = paginate(client, "describe_db_snapshots", "DBSnapshots")
        except ClientError as exc:
            self.logger.warning(
                "rds_describe_db_snapshots_failed", region=region, error=str(exc)
            )
            return resources

        for snap in snapshots:
            snap_id = snap["DBSnapshotIdentifier"]
            tags = self._get_rds_tags(client, snap.get("DBSnapshotArn", ""))

            config: dict[str, Any] = {
                "db_snapshot_identifier": snap_id,
                "db_snapshot_arn": snap.get("DBSnapshotArn", ""),
                "db_instance_identifier": snap.get("DBInstanceIdentifier", ""),
                "engine": snap.get("Engine", ""),
                "engine_version": snap.get("EngineVersion", ""),
                "status": snap.get("Status", ""),
                "allocated_storage": snap.get("AllocatedStorage", 0),
                "snapshot_type": snap.get("SnapshotType", ""),
                "encrypted": snap.get("Encrypted", False),
                "kms_key_id": snap.get("KmsKeyId", ""),
                "snapshot_create_time": str(snap.get("SnapshotCreateTime", "")),
                "master_username": snap.get("MasterUsername", ""),
                "storage_type": snap.get("StorageType", ""),
                "iam_database_authentication_enabled": snap.get(
                    "IAMDatabaseAuthenticationEnabled", False
                ),
            }

            # Check public sharing
            try:
                attrs = client.describe_db_snapshot_attributes(
                    DBSnapshotIdentifier=snap_id
                )
                result = attrs.get("DBSnapshotAttributesResult", {})
                snap_attrs = result.get("DBSnapshotAttributes", [])
                restore_attr = next(
                    (a for a in snap_attrs if a.get("AttributeName") == "restore"),
                    None,
                )
                if restore_attr:
                    values = restore_attr.get("AttributeValues", [])
                    config["public"] = "all" in values
                    config["shared_accounts"] = [v for v in values if v != "all"]
                else:
                    config["public"] = False
                    config["shared_accounts"] = []
            except ClientError as exc:
                self.logger.warning(
                    "rds_snapshot_attrs_failed", snapshot=snap_id, error=str(exc)
                )

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="db_snapshot",
                    resource_id=snap.get("DBSnapshotArn", snap_id),
                    resource_name=snap_id,
                    configuration=config,
                    tags=tags,
                )
            )
        return resources

    # ------------------------------------------------------------------
    # DB Cluster Snapshots
    # ------------------------------------------------------------------

    def _collect_db_cluster_snapshots(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            snapshots = paginate(
                client, "describe_db_cluster_snapshots", "DBClusterSnapshots"
            )
        except ClientError as exc:
            self.logger.warning(
                "rds_describe_cluster_snapshots_failed", region=region, error=str(exc)
            )
            return resources

        for snap in snapshots:
            snap_id = snap["DBClusterSnapshotIdentifier"]
            tags = self._get_rds_tags(client, snap.get("DBClusterSnapshotArn", ""))

            config: dict[str, Any] = {
                "db_cluster_snapshot_identifier": snap_id,
                "db_cluster_snapshot_arn": snap.get("DBClusterSnapshotArn", ""),
                "db_cluster_identifier": snap.get("DBClusterIdentifier", ""),
                "engine": snap.get("Engine", ""),
                "engine_version": snap.get("EngineVersion", ""),
                "status": snap.get("Status", ""),
                "snapshot_type": snap.get("SnapshotType", ""),
                "storage_encrypted": snap.get("StorageEncrypted", False),
                "kms_key_id": snap.get("KmsKeyId", ""),
                "snapshot_create_time": str(snap.get("SnapshotCreateTime", "")),
                "master_username": snap.get("MasterUsername", ""),
                "port": snap.get("Port", 0),
                "vpc_id": snap.get("VpcId", ""),
            }

            # Check public sharing
            try:
                attrs = client.describe_db_cluster_snapshot_attributes(
                    DBClusterSnapshotIdentifier=snap_id
                )
                result = attrs.get("DBClusterSnapshotAttributesResult", {})
                snap_attrs = result.get("DBClusterSnapshotAttributes", [])
                restore_attr = next(
                    (a for a in snap_attrs if a.get("AttributeName") == "restore"),
                    None,
                )
                if restore_attr:
                    values = restore_attr.get("AttributeValues", [])
                    config["public"] = "all" in values
                    config["shared_accounts"] = [v for v in values if v != "all"]
                else:
                    config["public"] = False
                    config["shared_accounts"] = []
            except ClientError as exc:
                self.logger.warning(
                    "rds_cluster_snapshot_attrs_failed",
                    snapshot=snap_id,
                    error=str(exc),
                )

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="db_cluster_snapshot",
                    resource_id=snap.get("DBClusterSnapshotArn", snap_id),
                    resource_name=snap_id,
                    configuration=config,
                    tags=tags,
                )
            )
        return resources

    # ------------------------------------------------------------------
    # Tag helper
    # ------------------------------------------------------------------

    def _get_rds_tags(self, client: Any, arn: str) -> dict[str, str]:
        """RDS resources return tags via list_tags_for_resource."""
        if not arn:
            return {}
        try:
            resp = client.list_tags_for_resource(ResourceName=arn)
            return self._parse_tags(resp.get("TagList", []))
        except ClientError:
            return {}
