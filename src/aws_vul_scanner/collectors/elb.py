"""AWS Elastic Load Balancing resource collector (ALB/NLB + Classic)."""

from __future__ import annotations

from botocore.exceptions import ClientError

from aws_vul_scanner.collectors import register_collector
from aws_vul_scanner.collectors.base import BaseCollector
from aws_vul_scanner.models import Resource


@register_collector
class ELBCollector(BaseCollector):
    service_name = "elb"

    def collect(self) -> list[Resource]:
        resources: list[Resource] = []
        for region in self.regions:
            try:
                resources.extend(self._collect_v2_load_balancers(region))
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_collect_v2_load_balancers",
                    region=region,
                    error=str(exc),
                )
            try:
                resources.extend(self._collect_classic_load_balancers(region))
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_collect_classic_load_balancers",
                    region=region,
                    error=str(exc),
                )
        return resources

    # -------------------------------------------------------------------------
    # ALB / NLB (Elastic Load Balancing v2)
    # -------------------------------------------------------------------------

    def _collect_v2_load_balancers(self, region: str) -> list[Resource]:
        resources: list[Resource] = []
        client = self._get_client("elbv2", region)

        paginator = client.get_paginator("describe_load_balancers")
        for page in paginator.paginate():
            for lb in page.get("LoadBalancers", []):
                lb_arn = lb["LoadBalancerArn"]
                lb_name = lb.get("LoadBalancerName", "")

                configuration: dict = {
                    "arn": lb_arn,
                    "name": lb_name,
                    "dns_name": lb.get("DNSName", ""),
                    "canonical_hosted_zone_id": lb.get(
                        "CanonicalHostedZoneId", ""
                    ),
                    "scheme": lb.get("Scheme", ""),
                    "type": lb.get("Type", ""),
                    "state": lb.get("State", {}),
                    "vpc_id": lb.get("VpcId", ""),
                    "availability_zones": lb.get("AvailabilityZones", []),
                    "security_groups": lb.get("SecurityGroups", []),
                    "ip_address_type": lb.get("IpAddressType", ""),
                    "customer_owned_ipv4_pool": lb.get(
                        "CustomerOwnedIpv4Pool", ""
                    ),
                    "created_time": (
                        lb["CreatedTime"].isoformat()
                        if lb.get("CreatedTime")
                        else None
                    ),
                }

                # Get LB attributes
                try:
                    attrs_resp = client.describe_load_balancer_attributes(
                        LoadBalancerArn=lb_arn
                    )
                    attrs = {}
                    for attr in attrs_resp.get("Attributes", []):
                        attrs[attr["Key"]] = attr["Value"]
                    configuration["attributes"] = attrs
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_get_lb_attributes",
                        lb=lb_name,
                        error=str(exc),
                    )
                    configuration["attributes"] = {}

                # Get listeners
                try:
                    configuration["listeners"] = self._get_v2_listeners(
                        client, lb_arn
                    )
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_get_listeners",
                        lb=lb_name,
                        error=str(exc),
                    )
                    configuration["listeners"] = []

                # Get target groups associated with this LB
                try:
                    configuration["target_groups"] = self._get_v2_target_groups(
                        client, lb_arn
                    )
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_get_target_groups",
                        lb=lb_name,
                        error=str(exc),
                    )
                    configuration["target_groups"] = []

                # Get tags
                tags: dict[str, str] = {}
                try:
                    tag_resp = client.describe_tags(ResourceArns=[lb_arn])
                    for tag_desc in tag_resp.get("TagDescriptions", []):
                        tags = self._parse_tags(tag_desc.get("Tags", []))
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_get_lb_tags",
                        lb=lb_name,
                        error=str(exc),
                    )

                resources.append(
                    self._build_resource(
                        region=region,
                        resource_type=lb.get("Type", "application"),
                        resource_id=lb_arn,
                        resource_name=lb_name,
                        configuration=configuration,
                        tags=tags,
                    )
                )

        return resources

    def _get_v2_listeners(self, client, lb_arn: str) -> list[dict]:
        listeners = []
        paginator = client.get_paginator("describe_listeners")
        for page in paginator.paginate(LoadBalancerArn=lb_arn):
            for listener in page.get("Listeners", []):
                listener_data = {
                    "arn": listener.get("ListenerArn", ""),
                    "port": listener.get("Port", 0),
                    "protocol": listener.get("Protocol", ""),
                    "ssl_policy": listener.get("SslPolicy", ""),
                    "certificates": listener.get("Certificates", []),
                    "default_actions": listener.get("DefaultActions", []),
                    "alpn_policy": listener.get("AlpnPolicy", []),
                    "mutual_authentication": listener.get(
                        "MutualAuthentication", {}
                    ),
                }

                # Get listener rules
                try:
                    rules_resp = client.describe_rules(
                        ListenerArn=listener["ListenerArn"]
                    )
                    listener_data["rules"] = [
                        {
                            "arn": rule.get("RuleArn", ""),
                            "priority": rule.get("Priority", ""),
                            "conditions": rule.get("Conditions", []),
                            "actions": rule.get("Actions", []),
                            "is_default": rule.get("IsDefault", False),
                        }
                        for rule in rules_resp.get("Rules", [])
                    ]
                except ClientError:
                    listener_data["rules"] = []

                listeners.append(listener_data)
        return listeners

    def _get_v2_target_groups(self, client, lb_arn: str) -> list[dict]:
        target_groups = []
        paginator = client.get_paginator("describe_target_groups")
        for page in paginator.paginate(LoadBalancerArn=lb_arn):
            for tg in page.get("TargetGroups", []):
                tg_arn = tg.get("TargetGroupArn", "")
                tg_data = {
                    "arn": tg_arn,
                    "name": tg.get("TargetGroupName", ""),
                    "protocol": tg.get("Protocol", ""),
                    "port": tg.get("Port", 0),
                    "vpc_id": tg.get("VpcId", ""),
                    "health_check": {
                        "protocol": tg.get("HealthCheckProtocol", ""),
                        "port": tg.get("HealthCheckPort", ""),
                        "enabled": tg.get("HealthCheckEnabled", True),
                        "interval_seconds": tg.get(
                            "HealthCheckIntervalSeconds", 30
                        ),
                        "timeout_seconds": tg.get(
                            "HealthCheckTimeoutSeconds", 5
                        ),
                        "healthy_threshold_count": tg.get(
                            "HealthyThresholdCount", 5
                        ),
                        "unhealthy_threshold_count": tg.get(
                            "UnhealthyThresholdCount", 2
                        ),
                        "path": tg.get("HealthCheckPath", ""),
                        "matcher": tg.get("Matcher", {}),
                    },
                    "target_type": tg.get("TargetType", ""),
                    "protocol_version": tg.get("ProtocolVersion", ""),
                    "ip_address_type": tg.get("IpAddressType", ""),
                }

                # Get target group attributes
                try:
                    attrs_resp = client.describe_target_group_attributes(
                        TargetGroupArn=tg_arn
                    )
                    attrs = {}
                    for attr in attrs_resp.get("Attributes", []):
                        attrs[attr["Key"]] = attr["Value"]
                    tg_data["attributes"] = attrs
                except ClientError:
                    tg_data["attributes"] = {}

                target_groups.append(tg_data)
        return target_groups

    # -------------------------------------------------------------------------
    # Classic Load Balancers
    # -------------------------------------------------------------------------

    def _collect_classic_load_balancers(self, region: str) -> list[Resource]:
        resources: list[Resource] = []
        client = self._get_client("elb", region)

        paginator = client.get_paginator("describe_load_balancers")
        for page in paginator.paginate():
            for lb in page.get("LoadBalancerDescriptions", []):
                lb_name = lb.get("LoadBalancerName", "")
                dns_name = lb.get("DNSName", "")

                configuration: dict = {
                    "name": lb_name,
                    "dns_name": dns_name,
                    "canonical_hosted_zone_name": lb.get(
                        "CanonicalHostedZoneName", ""
                    ),
                    "canonical_hosted_zone_name_id": lb.get(
                        "CanonicalHostedZoneNameID", ""
                    ),
                    "scheme": lb.get("Scheme", ""),
                    "vpc_id": lb.get("VPCId", ""),
                    "subnets": lb.get("Subnets", []),
                    "security_groups": lb.get("SecurityGroups", []),
                    "availability_zones": lb.get("AvailabilityZones", []),
                    "instances": lb.get("Instances", []),
                    "source_security_group": lb.get("SourceSecurityGroup", {}),
                    "created_time": (
                        lb["CreatedTime"].isoformat()
                        if lb.get("CreatedTime")
                        else None
                    ),
                    "listener_descriptions": lb.get(
                        "ListenerDescriptions", []
                    ),
                    "health_check": lb.get("HealthCheck", {}),
                    "policies": {
                        "app_cookie_stickiness_policies": lb.get(
                            "Policies", {}
                        ).get("AppCookieStickinessPolicies", []),
                        "lb_cookie_stickiness_policies": lb.get(
                            "Policies", {}
                        ).get("LBCookieStickinessPolicies", []),
                        "other_policies": lb.get("Policies", {}).get(
                            "OtherPolicies", []
                        ),
                    },
                    "backend_server_descriptions": lb.get(
                        "BackendServerDescriptions", []
                    ),
                }

                # Get CLB attributes
                try:
                    attrs_resp = client.describe_load_balancer_attributes(
                        LoadBalancerName=lb_name
                    )
                    lb_attrs = attrs_resp.get("LoadBalancerAttributes", {})
                    configuration["attributes"] = {
                        "cross_zone_load_balancing": lb_attrs.get(
                            "CrossZoneLoadBalancing", {}
                        ),
                        "access_log": lb_attrs.get("AccessLog", {}),
                        "connection_draining": lb_attrs.get(
                            "ConnectionDraining", {}
                        ),
                        "connection_settings": lb_attrs.get(
                            "ConnectionSettings", {}
                        ),
                        "additional_attributes": lb_attrs.get(
                            "AdditionalAttributes", []
                        ),
                    }
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_get_clb_attributes",
                        lb=lb_name,
                        error=str(exc),
                    )
                    configuration["attributes"] = {}

                # Get tags
                tags: dict[str, str] = {}
                try:
                    tag_resp = client.describe_tags(
                        LoadBalancerNames=[lb_name]
                    )
                    for tag_desc in tag_resp.get("TagDescriptions", []):
                        tags = self._parse_tags(tag_desc.get("Tags", []))
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_get_clb_tags",
                        lb=lb_name,
                        error=str(exc),
                    )

                resources.append(
                    self._build_resource(
                        region=region,
                        resource_type="classic",
                        resource_id=lb_name,
                        resource_name=lb_name,
                        configuration=configuration,
                        tags=tags,
                    )
                )

        return resources
