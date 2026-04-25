"""AWS EKS resource collector."""

from __future__ import annotations

from botocore.exceptions import ClientError

from aws_vul_scanner.collectors import register_collector
from aws_vul_scanner.collectors.base import BaseCollector
from aws_vul_scanner.models import Resource


@register_collector
class EKSCollector(BaseCollector):
    service_name = "eks"

    def collect(self) -> list[Resource]:
        resources: list[Resource] = []
        for region in self.regions:
            try:
                resources.extend(self._collect_clusters(region))
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_collect_eks_clusters",
                    region=region,
                    error=str(exc),
                )
        return resources

    def _collect_clusters(self, region: str) -> list[Resource]:
        resources: list[Resource] = []
        client = self._get_client("eks", region)

        cluster_names: list[str] = []
        paginator = client.get_paginator("list_clusters")
        for page in paginator.paginate():
            cluster_names.extend(page.get("clusters", []))

        for cluster_name in cluster_names:
            try:
                desc_resp = client.describe_cluster(name=cluster_name)
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_describe_eks_cluster",
                    cluster=cluster_name,
                    region=region,
                    error=str(exc),
                )
                continue

            cluster = desc_resp.get("cluster", {})
            cluster_arn = cluster.get("arn", "")

            vpc_config = cluster.get("resourcesVpcConfig", {})
            configuration = {
                "arn": cluster_arn,
                "name": cluster_name,
                "status": cluster.get("status", ""),
                "version": cluster.get("version", ""),
                "platform_version": cluster.get("platformVersion", ""),
                "role_arn": cluster.get("roleArn", ""),
                "resources_vpc_config": {
                    "subnet_ids": vpc_config.get("subnetIds", []),
                    "security_group_ids": vpc_config.get("securityGroupIds", []),
                    "cluster_security_group_id": vpc_config.get(
                        "clusterSecurityGroupId", ""
                    ),
                    "vpc_id": vpc_config.get("vpcId", ""),
                    "endpoint_public_access": vpc_config.get(
                        "endpointPublicAccess", True
                    ),
                    "endpoint_private_access": vpc_config.get(
                        "endpointPrivateAccess", False
                    ),
                    "public_access_cidrs": vpc_config.get("publicAccessCidrs", []),
                },
                "kubernetes_network_config": cluster.get(
                    "kubernetesNetworkConfig", {}
                ),
                "logging": cluster.get("logging", {}),
                "identity": cluster.get("identity", {}),
                "endpoint": cluster.get("endpoint", ""),
                "certificate_authority": cluster.get("certificateAuthority", {}),
                "encryption_config": cluster.get("encryptionConfig", []),
                "connector_config": cluster.get("connectorConfig", {}),
                "health": cluster.get("health", {}),
                "outpost_config": cluster.get("outpostConfig", {}),
                "access_config": cluster.get("accessConfig", {}),
                "created_at": (
                    cluster["createdAt"].isoformat()
                    if cluster.get("createdAt")
                    else None
                ),
            }

            tags = cluster.get("tags", {})

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="cluster",
                    resource_id=cluster_arn,
                    resource_name=cluster_name,
                    configuration=configuration,
                    tags=tags,
                )
            )

            # Collect node groups for this cluster
            try:
                resources.extend(
                    self._collect_node_groups(region, client, cluster_name)
                )
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_collect_node_groups",
                    cluster=cluster_name,
                    region=region,
                    error=str(exc),
                )

        return resources

    def _collect_node_groups(
        self, region: str, client, cluster_name: str
    ) -> list[Resource]:
        resources: list[Resource] = []

        node_group_names: list[str] = []
        paginator = client.get_paginator("list_nodegroups")
        for page in paginator.paginate(clusterName=cluster_name):
            node_group_names.extend(page.get("nodegroups", []))

        for ng_name in node_group_names:
            try:
                desc_resp = client.describe_nodegroup(
                    clusterName=cluster_name,
                    nodegroupName=ng_name,
                )
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_describe_node_group",
                    cluster=cluster_name,
                    node_group=ng_name,
                    error=str(exc),
                )
                continue

            ng = desc_resp.get("nodegroup", {})
            ng_arn = ng.get("nodegroupArn", "")

            configuration = {
                "arn": ng_arn,
                "name": ng_name,
                "cluster_name": cluster_name,
                "status": ng.get("status", ""),
                "capacity_type": ng.get("capacityType", ""),
                "scaling_config": ng.get("scalingConfig", {}),
                "instance_types": ng.get("instanceTypes", []),
                "subnets": ng.get("subnets", []),
                "remote_access": ng.get("remoteAccess", {}),
                "ami_type": ng.get("amiType", ""),
                "node_role": ng.get("nodeRole", ""),
                "labels": ng.get("labels", {}),
                "taints": ng.get("taints", []),
                "resources": ng.get("resources", {}),
                "disk_size": ng.get("diskSize", 0),
                "health": ng.get("health", {}),
                "update_config": ng.get("updateConfig", {}),
                "launch_template": ng.get("launchTemplate", {}),
                "release_version": ng.get("releaseVersion", ""),
                "version": ng.get("version", ""),
                "created_at": (
                    ng["createdAt"].isoformat() if ng.get("createdAt") else None
                ),
                "modified_at": (
                    ng["modifiedAt"].isoformat() if ng.get("modifiedAt") else None
                ),
            }

            tags = ng.get("tags", {})

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="node_group",
                    resource_id=ng_arn,
                    resource_name=ng_name,
                    configuration=configuration,
                    tags=tags,
                )
            )

        return resources
