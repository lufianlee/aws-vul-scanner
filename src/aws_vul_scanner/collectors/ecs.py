"""AWS ECS resource collector."""

from __future__ import annotations

from botocore.exceptions import ClientError

from aws_vul_scanner.collectors import register_collector
from aws_vul_scanner.collectors.base import BaseCollector
from aws_vul_scanner.models import Resource


@register_collector
class ECSCollector(BaseCollector):
    service_name = "ecs"

    def collect(self) -> list[Resource]:
        resources: list[Resource] = []
        for region in self.regions:
            try:
                resources.extend(self._collect_clusters(region))
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_collect_ecs_clusters",
                    region=region,
                    error=str(exc),
                )
            try:
                resources.extend(self._collect_task_definitions(region))
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_collect_task_definitions",
                    region=region,
                    error=str(exc),
                )
        return resources

    def _collect_clusters(self, region: str) -> list[Resource]:
        resources: list[Resource] = []
        client = self._get_client("ecs", region)

        cluster_arns: list[str] = []
        paginator = client.get_paginator("list_clusters")
        for page in paginator.paginate():
            cluster_arns.extend(page.get("clusterArns", []))

        if not cluster_arns:
            return resources

        # describe_clusters supports up to 100 clusters at a time
        for i in range(0, len(cluster_arns), 100):
            batch = cluster_arns[i : i + 100]
            try:
                desc_resp = client.describe_clusters(
                    clusters=batch,
                    include=[
                        "ATTACHMENTS",
                        "CONFIGURATIONS",
                        "SETTINGS",
                        "STATISTICS",
                        "TAGS",
                    ],
                )
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_describe_clusters",
                    region=region,
                    error=str(exc),
                )
                continue

            for cluster in desc_resp.get("clusters", []):
                cluster_arn = cluster["clusterArn"]
                cluster_name = cluster.get("clusterName", "")

                configuration = {
                    "arn": cluster_arn,
                    "name": cluster_name,
                    "status": cluster.get("status", ""),
                    "registered_container_instances_count": cluster.get(
                        "registeredContainerInstancesCount", 0
                    ),
                    "running_tasks_count": cluster.get("runningTasksCount", 0),
                    "pending_tasks_count": cluster.get("pendingTasksCount", 0),
                    "active_services_count": cluster.get("activeServicesCount", 0),
                    "statistics": cluster.get("statistics", []),
                    "settings": cluster.get("settings", []),
                    "capacity_providers": cluster.get("capacityProviders", []),
                    "default_capacity_provider_strategy": cluster.get(
                        "defaultCapacityProviderStrategy", []
                    ),
                    "attachments": cluster.get("attachments", []),
                    "configuration": cluster.get("configuration", {}),
                    "service_connect_defaults": cluster.get(
                        "serviceConnectDefaults", {}
                    ),
                }

                tags = self._parse_tags(cluster.get("tags"))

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

                # Collect services for this cluster
                try:
                    resources.extend(
                        self._collect_services(region, client, cluster_arn)
                    )
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_collect_services",
                        cluster=cluster_name,
                        region=region,
                        error=str(exc),
                    )

        return resources

    def _collect_services(
        self, region: str, client, cluster_arn: str
    ) -> list[Resource]:
        resources: list[Resource] = []

        service_arns: list[str] = []
        paginator = client.get_paginator("list_services")
        for page in paginator.paginate(cluster=cluster_arn):
            service_arns.extend(page.get("serviceArns", []))

        if not service_arns:
            return resources

        # describe_services supports up to 10 services at a time
        for i in range(0, len(service_arns), 10):
            batch = service_arns[i : i + 10]
            try:
                desc_resp = client.describe_services(
                    cluster=cluster_arn,
                    services=batch,
                    include=["TAGS"],
                )
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_describe_services",
                    cluster=cluster_arn,
                    error=str(exc),
                )
                continue

            for service in desc_resp.get("services", []):
                service_arn = service["serviceArn"]
                service_name = service.get("serviceName", "")

                configuration = {
                    "arn": service_arn,
                    "name": service_name,
                    "cluster_arn": cluster_arn,
                    "status": service.get("status", ""),
                    "desired_count": service.get("desiredCount", 0),
                    "running_count": service.get("runningCount", 0),
                    "pending_count": service.get("pendingCount", 0),
                    "launch_type": service.get("launchType", ""),
                    "capacity_provider_strategy": service.get(
                        "capacityProviderStrategy", []
                    ),
                    "platform_version": service.get("platformVersion", ""),
                    "platform_family": service.get("platformFamily", ""),
                    "task_definition": service.get("taskDefinition", ""),
                    "deployment_configuration": service.get(
                        "deploymentConfiguration", {}
                    ),
                    "deployments": service.get("deployments", []),
                    "role_arn": service.get("roleArn", ""),
                    "events": service.get("events", [])[:10],
                    "placement_constraints": service.get("placementConstraints", []),
                    "placement_strategy": service.get("placementStrategy", []),
                    "network_configuration": service.get("networkConfiguration", {}),
                    "health_check_grace_period_seconds": service.get(
                        "healthCheckGracePeriodSeconds", 0
                    ),
                    "scheduling_strategy": service.get("schedulingStrategy", ""),
                    "deployment_controller": service.get("deploymentController", {}),
                    "load_balancers": service.get("loadBalancers", []),
                    "service_registries": service.get("serviceRegistries", []),
                    "enable_ecs_managed_tags": service.get(
                        "enableECSManagedTags", False
                    ),
                    "propagate_tags": service.get("propagateTags", ""),
                    "enable_execute_command": service.get(
                        "enableExecuteCommand", False
                    ),
                    "service_connect_configuration": service.get(
                        "serviceConnectConfiguration", {}
                    ),
                }

                tags = self._parse_tags(service.get("tags"))

                resources.append(
                    self._build_resource(
                        region=region,
                        resource_type="service",
                        resource_id=service_arn,
                        resource_name=service_name,
                        configuration=configuration,
                        tags=tags,
                    )
                )

        return resources

    def _collect_task_definitions(self, region: str) -> list[Resource]:
        resources: list[Resource] = []
        client = self._get_client("ecs", region)

        # Collect only ACTIVE task definition families, then get latest revision
        task_def_arns: list[str] = []
        paginator = client.get_paginator("list_task_definitions")
        for page in paginator.paginate(status="ACTIVE", sort="DESC"):
            task_def_arns.extend(page.get("taskDefinitionArns", []))

        # Deduplicate by family to only get the latest revision per family
        seen_families: set[str] = set()
        unique_arns: list[str] = []
        for arn in task_def_arns:
            # ARN format: arn:aws:ecs:region:account:task-definition/family:revision
            family = arn.rsplit(":", 1)[0]  # strip revision number
            if family not in seen_families:
                seen_families.add(family)
                unique_arns.append(arn)

        for td_arn in unique_arns:
            try:
                desc_resp = client.describe_task_definition(
                    taskDefinition=td_arn,
                    include=["TAGS"],
                )
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_describe_task_definition",
                    task_definition=td_arn,
                    error=str(exc),
                )
                continue

            task_def = desc_resp.get("taskDefinition", {})
            td_arn_actual = task_def.get("taskDefinitionArn", td_arn)
            family = task_def.get("family", "")

            configuration = {
                "arn": td_arn_actual,
                "family": family,
                "revision": task_def.get("revision", 0),
                "status": task_def.get("status", ""),
                "container_definitions": task_def.get("containerDefinitions", []),
                "volumes": task_def.get("volumes", []),
                "task_role_arn": task_def.get("taskRoleArn", ""),
                "execution_role_arn": task_def.get("executionRoleArn", ""),
                "network_mode": task_def.get("networkMode", ""),
                "placement_constraints": task_def.get("placementConstraints", []),
                "compatibilities": task_def.get("compatibilities", []),
                "requires_compatibilities": task_def.get(
                    "requiresCompatibilities", []
                ),
                "cpu": task_def.get("cpu", ""),
                "memory": task_def.get("memory", ""),
                "pid_mode": task_def.get("pidMode", ""),
                "ipc_mode": task_def.get("ipcMode", ""),
                "proxy_configuration": task_def.get("proxyConfiguration", {}),
                "inference_accelerators": task_def.get("inferenceAccelerators", []),
                "ephemeral_storage": task_def.get("ephemeralStorage", {}),
                "runtime_platform": task_def.get("runtimePlatform", {}),
                "registered_at": (
                    task_def["registeredAt"].isoformat()
                    if task_def.get("registeredAt")
                    else None
                ),
                "registered_by": task_def.get("registeredBy", ""),
            }

            tags = self._parse_tags(desc_resp.get("tags"))

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="task_definition",
                    resource_id=td_arn_actual,
                    resource_name=family,
                    configuration=configuration,
                    tags=tags,
                )
            )

        return resources
