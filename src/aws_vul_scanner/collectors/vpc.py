"""VPC resource collector -- regional service.

Collects VPCs, subnets, internet gateways, NAT gateways, route tables,
network ACLs, VPC flow logs, VPC endpoints, and VPC peering connections.
"""

from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError

from aws_vul_scanner.collectors import register_collector
from aws_vul_scanner.collectors.base import BaseCollector
from aws_vul_scanner.models import Resource
from aws_vul_scanner.utils.pagination import paginate


@register_collector
class VPCCollector(BaseCollector):
    service_name = "vpc"

    def collect(self) -> list[Resource]:
        resources: list[Resource] = []
        for region in self.regions:
            try:
                client = self._get_client("ec2", region=region)
                resources.extend(self._collect_vpcs(client, region))
                resources.extend(self._collect_subnets(client, region))
                resources.extend(self._collect_internet_gateways(client, region))
                resources.extend(self._collect_nat_gateways(client, region))
                resources.extend(self._collect_route_tables(client, region))
                resources.extend(self._collect_network_acls(client, region))
                resources.extend(self._collect_flow_logs(client, region))
                resources.extend(self._collect_vpc_endpoints(client, region))
                resources.extend(self._collect_peering_connections(client, region))
            except ClientError as exc:
                self.logger.warning("vpc_region_failed", region=region, error=str(exc))

        self.logger.info("vpc_collection_complete", resource_count=len(resources))
        return resources

    # ------------------------------------------------------------------
    # VPCs
    # ------------------------------------------------------------------

    def _collect_vpcs(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            vpcs = paginate(client, "describe_vpcs", "Vpcs")
        except ClientError as exc:
            self.logger.warning("vpc_describe_vpcs_failed", region=region, error=str(exc))
            return resources

        for vpc in vpcs:
            vpc_id = vpc["VpcId"]
            tags = self._parse_tags(vpc.get("Tags"))

            config: dict[str, Any] = {
                "vpc_id": vpc_id,
                "state": vpc.get("State", ""),
                "cidr_block": vpc.get("CidrBlock", ""),
                "cidr_block_association_set": [
                    {
                        "cidr_block": a.get("CidrBlock", ""),
                        "state": a.get("CidrBlockState", {}).get("State", ""),
                        "association_id": a.get("AssociationId", ""),
                    }
                    for a in vpc.get("CidrBlockAssociationSet", [])
                ],
                "ipv6_cidr_block_association_set": [
                    {
                        "ipv6_cidr_block": a.get("Ipv6CidrBlock", ""),
                        "state": a.get("Ipv6CidrBlockState", {}).get("State", ""),
                        "association_id": a.get("AssociationId", ""),
                    }
                    for a in vpc.get("Ipv6CidrBlockAssociationSet", [])
                ],
                "dhcp_options_id": vpc.get("DhcpOptionsId", ""),
                "instance_tenancy": vpc.get("InstanceTenancy", ""),
                "is_default": vpc.get("IsDefault", False),
                "owner_id": vpc.get("OwnerId", ""),
            }

            # DNS settings
            try:
                dns_support = client.describe_vpc_attribute(
                    VpcId=vpc_id, Attribute="enableDnsSupport"
                )
                config["enable_dns_support"] = (
                    dns_support.get("EnableDnsSupport", {}).get("Value", False)
                )
            except ClientError as exc:
                self.logger.warning(
                    "vpc_dns_support_failed", vpc=vpc_id, error=str(exc)
                )

            try:
                dns_hostnames = client.describe_vpc_attribute(
                    VpcId=vpc_id, Attribute="enableDnsHostnames"
                )
                config["enable_dns_hostnames"] = (
                    dns_hostnames.get("EnableDnsHostnames", {}).get("Value", False)
                )
            except ClientError as exc:
                self.logger.warning(
                    "vpc_dns_hostnames_failed", vpc=vpc_id, error=str(exc)
                )

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="vpc",
                    resource_id=vpc_id,
                    resource_name=tags.get("Name", ""),
                    configuration=config,
                    tags=tags,
                )
            )
        return resources

    # ------------------------------------------------------------------
    # Subnets
    # ------------------------------------------------------------------

    def _collect_subnets(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            subnets = paginate(client, "describe_subnets", "Subnets")
        except ClientError as exc:
            self.logger.warning("vpc_describe_subnets_failed", region=region, error=str(exc))
            return resources

        for subnet in subnets:
            subnet_id = subnet["SubnetId"]
            tags = self._parse_tags(subnet.get("Tags"))

            config: dict[str, Any] = {
                "subnet_id": subnet_id,
                "vpc_id": subnet.get("VpcId", ""),
                "cidr_block": subnet.get("CidrBlock", ""),
                "availability_zone": subnet.get("AvailabilityZone", ""),
                "availability_zone_id": subnet.get("AvailabilityZoneId", ""),
                "state": subnet.get("State", ""),
                "available_ip_address_count": subnet.get("AvailableIpAddressCount", 0),
                "map_public_ip_on_launch": subnet.get("MapPublicIpOnLaunch", False),
                "default_for_az": subnet.get("DefaultForAz", False),
                "assign_ipv6_address_on_creation": subnet.get(
                    "AssignIpv6AddressOnCreation", False
                ),
                "owner_id": subnet.get("OwnerId", ""),
            }

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="subnet",
                    resource_id=subnet_id,
                    resource_name=tags.get("Name", ""),
                    configuration=config,
                    tags=tags,
                )
            )
        return resources

    # ------------------------------------------------------------------
    # Internet Gateways
    # ------------------------------------------------------------------

    def _collect_internet_gateways(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            igws = paginate(client, "describe_internet_gateways", "InternetGateways")
        except ClientError as exc:
            self.logger.warning("vpc_describe_igws_failed", region=region, error=str(exc))
            return resources

        for igw in igws:
            igw_id = igw["InternetGatewayId"]
            tags = self._parse_tags(igw.get("Tags"))

            config: dict[str, Any] = {
                "internet_gateway_id": igw_id,
                "attachments": [
                    {
                        "vpc_id": a.get("VpcId", ""),
                        "state": a.get("State", ""),
                    }
                    for a in igw.get("Attachments", [])
                ],
                "owner_id": igw.get("OwnerId", ""),
            }

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="internet_gateway",
                    resource_id=igw_id,
                    resource_name=tags.get("Name", ""),
                    configuration=config,
                    tags=tags,
                )
            )
        return resources

    # ------------------------------------------------------------------
    # NAT Gateways
    # ------------------------------------------------------------------

    def _collect_nat_gateways(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            ngws = paginate(client, "describe_nat_gateways", "NatGateways")
        except ClientError as exc:
            self.logger.warning("vpc_describe_ngws_failed", region=region, error=str(exc))
            return resources

        for ngw in ngws:
            ngw_id = ngw["NatGatewayId"]
            tags = self._parse_tags(ngw.get("Tags"))

            config: dict[str, Any] = {
                "nat_gateway_id": ngw_id,
                "vpc_id": ngw.get("VpcId", ""),
                "subnet_id": ngw.get("SubnetId", ""),
                "state": ngw.get("State", ""),
                "connectivity_type": ngw.get("ConnectivityType", ""),
                "create_time": str(ngw.get("CreateTime", "")),
                "nat_gateway_addresses": [
                    {
                        "allocation_id": a.get("AllocationId", ""),
                        "network_interface_id": a.get("NetworkInterfaceId", ""),
                        "private_ip": a.get("PrivateIp", ""),
                        "public_ip": a.get("PublicIp", ""),
                    }
                    for a in ngw.get("NatGatewayAddresses", [])
                ],
            }

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="nat_gateway",
                    resource_id=ngw_id,
                    resource_name=tags.get("Name", ""),
                    configuration=config,
                    tags=tags,
                )
            )
        return resources

    # ------------------------------------------------------------------
    # Route Tables
    # ------------------------------------------------------------------

    def _collect_route_tables(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            rts = paginate(client, "describe_route_tables", "RouteTables")
        except ClientError as exc:
            self.logger.warning("vpc_describe_route_tables_failed", region=region, error=str(exc))
            return resources

        for rt in rts:
            rt_id = rt["RouteTableId"]
            tags = self._parse_tags(rt.get("Tags"))

            config: dict[str, Any] = {
                "route_table_id": rt_id,
                "vpc_id": rt.get("VpcId", ""),
                "owner_id": rt.get("OwnerId", ""),
                "associations": [
                    {
                        "route_table_association_id": a.get("RouteTableAssociationId", ""),
                        "subnet_id": a.get("SubnetId", ""),
                        "gateway_id": a.get("GatewayId", ""),
                        "main": a.get("Main", False),
                        "state": a.get("AssociationState", {}).get("State", ""),
                    }
                    for a in rt.get("Associations", [])
                ],
                "routes": [
                    {
                        "destination_cidr_block": r.get("DestinationCidrBlock", ""),
                        "destination_ipv6_cidr_block": r.get(
                            "DestinationIpv6CidrBlock", ""
                        ),
                        "destination_prefix_list_id": r.get(
                            "DestinationPrefixListId", ""
                        ),
                        "gateway_id": r.get("GatewayId", ""),
                        "nat_gateway_id": r.get("NatGatewayId", ""),
                        "transit_gateway_id": r.get("TransitGatewayId", ""),
                        "vpc_peering_connection_id": r.get(
                            "VpcPeeringConnectionId", ""
                        ),
                        "network_interface_id": r.get("NetworkInterfaceId", ""),
                        "instance_id": r.get("InstanceId", ""),
                        "state": r.get("State", ""),
                        "origin": r.get("Origin", ""),
                    }
                    for r in rt.get("Routes", [])
                ],
                "propagating_vgws": [
                    v.get("GatewayId", "") for v in rt.get("PropagatingVgws", [])
                ],
            }

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="route_table",
                    resource_id=rt_id,
                    resource_name=tags.get("Name", ""),
                    configuration=config,
                    tags=tags,
                )
            )
        return resources

    # ------------------------------------------------------------------
    # Network ACLs
    # ------------------------------------------------------------------

    def _collect_network_acls(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            nacls = paginate(client, "describe_network_acls", "NetworkAcls")
        except ClientError as exc:
            self.logger.warning("vpc_describe_nacls_failed", region=region, error=str(exc))
            return resources

        for nacl in nacls:
            nacl_id = nacl["NetworkAclId"]
            tags = self._parse_tags(nacl.get("Tags"))

            config: dict[str, Any] = {
                "network_acl_id": nacl_id,
                "vpc_id": nacl.get("VpcId", ""),
                "is_default": nacl.get("IsDefault", False),
                "owner_id": nacl.get("OwnerId", ""),
                "associations": [
                    {
                        "network_acl_association_id": a.get(
                            "NetworkAclAssociationId", ""
                        ),
                        "subnet_id": a.get("SubnetId", ""),
                    }
                    for a in nacl.get("Associations", [])
                ],
                "entries": [
                    {
                        "rule_number": e.get("RuleNumber"),
                        "protocol": e.get("Protocol", ""),
                        "rule_action": e.get("RuleAction", ""),
                        "egress": e.get("Egress", False),
                        "cidr_block": e.get("CidrBlock", ""),
                        "ipv6_cidr_block": e.get("Ipv6CidrBlock", ""),
                        "port_range": e.get("PortRange"),
                        "icmp_type_code": e.get("IcmpTypeCode"),
                    }
                    for e in nacl.get("Entries", [])
                ],
            }

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="network_acl",
                    resource_id=nacl_id,
                    resource_name=tags.get("Name", ""),
                    configuration=config,
                    tags=tags,
                )
            )
        return resources

    # ------------------------------------------------------------------
    # VPC Flow Logs
    # ------------------------------------------------------------------

    def _collect_flow_logs(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            flow_logs = paginate(client, "describe_flow_logs", "FlowLogs")
        except ClientError as exc:
            self.logger.warning("vpc_describe_flow_logs_failed", region=region, error=str(exc))
            return resources

        for fl in flow_logs:
            fl_id = fl["FlowLogId"]
            tags = self._parse_tags(fl.get("Tags"))

            config: dict[str, Any] = {
                "flow_log_id": fl_id,
                "resource_id": fl.get("ResourceId", ""),
                "traffic_type": fl.get("TrafficType", ""),
                "log_destination_type": fl.get("LogDestinationType", ""),
                "log_destination": fl.get("LogDestination", ""),
                "log_group_name": fl.get("LogGroupName", ""),
                "deliver_logs_status": fl.get("DeliverLogsStatus", ""),
                "flow_log_status": fl.get("FlowLogStatus", ""),
                "log_format": fl.get("LogFormat", ""),
                "max_aggregation_interval": fl.get("MaxAggregationInterval"),
                "creation_time": str(fl.get("CreationTime", "")),
                "deliver_logs_permission_arn": fl.get("DeliverLogsPermissionArn", ""),
            }

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="flow_log",
                    resource_id=fl_id,
                    resource_name=tags.get("Name", ""),
                    configuration=config,
                    tags=tags,
                )
            )
        return resources

    # ------------------------------------------------------------------
    # VPC Endpoints
    # ------------------------------------------------------------------

    def _collect_vpc_endpoints(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            endpoints = paginate(client, "describe_vpc_endpoints", "VpcEndpoints")
        except ClientError as exc:
            self.logger.warning(
                "vpc_describe_endpoints_failed", region=region, error=str(exc)
            )
            return resources

        for ep in endpoints:
            ep_id = ep["VpcEndpointId"]
            tags = self._parse_tags(ep.get("Tags"))

            policy_doc = ep.get("PolicyDocument", "")
            if isinstance(policy_doc, str) and policy_doc:
                import json

                try:
                    policy_doc = json.loads(policy_doc)
                except (json.JSONDecodeError, ValueError):
                    pass

            config: dict[str, Any] = {
                "vpc_endpoint_id": ep_id,
                "vpc_endpoint_type": ep.get("VpcEndpointType", ""),
                "vpc_id": ep.get("VpcId", ""),
                "service_name": ep.get("ServiceName", ""),
                "state": ep.get("State", ""),
                "policy_document": policy_doc,
                "route_table_ids": ep.get("RouteTableIds", []),
                "subnet_ids": ep.get("SubnetIds", []),
                "network_interface_ids": ep.get("NetworkInterfaceIds", []),
                "groups": [
                    {"group_id": g.get("GroupId", ""), "group_name": g.get("GroupName", "")}
                    for g in ep.get("Groups", [])
                ],
                "private_dns_enabled": ep.get("PrivateDnsEnabled", False),
                "requester_managed": ep.get("RequesterManaged", False),
                "creation_timestamp": str(ep.get("CreationTimestamp", "")),
                "dns_entries": [
                    {
                        "dns_name": d.get("DnsName", ""),
                        "hosted_zone_id": d.get("HostedZoneId", ""),
                    }
                    for d in ep.get("DnsEntries", [])
                ],
                "owner_id": ep.get("OwnerId", ""),
            }

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="vpc_endpoint",
                    resource_id=ep_id,
                    resource_name=tags.get("Name", ""),
                    configuration=config,
                    tags=tags,
                )
            )
        return resources

    # ------------------------------------------------------------------
    # VPC Peering Connections
    # ------------------------------------------------------------------

    def _collect_peering_connections(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            peerings = paginate(
                client, "describe_vpc_peering_connections", "VpcPeeringConnections"
            )
        except ClientError as exc:
            self.logger.warning(
                "vpc_describe_peering_failed", region=region, error=str(exc)
            )
            return resources

        for pc in peerings:
            pc_id = pc["VpcPeeringConnectionId"]
            tags = self._parse_tags(pc.get("Tags"))

            accepter = pc.get("AccepterVpcInfo", {})
            requester = pc.get("RequesterVpcInfo", {})

            config: dict[str, Any] = {
                "vpc_peering_connection_id": pc_id,
                "status": pc.get("Status", {}).get("Code", ""),
                "status_message": pc.get("Status", {}).get("Message", ""),
                "accepter_vpc_info": {
                    "vpc_id": accepter.get("VpcId", ""),
                    "cidr_block": accepter.get("CidrBlock", ""),
                    "owner_id": accepter.get("OwnerId", ""),
                    "region": accepter.get("Region", ""),
                    "peering_options": accepter.get("PeeringOptions", {}),
                },
                "requester_vpc_info": {
                    "vpc_id": requester.get("VpcId", ""),
                    "cidr_block": requester.get("CidrBlock", ""),
                    "owner_id": requester.get("OwnerId", ""),
                    "region": requester.get("Region", ""),
                    "peering_options": requester.get("PeeringOptions", {}),
                },
                "expiration_time": str(pc.get("ExpirationTime", "")),
            }

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="vpc_peering_connection",
                    resource_id=pc_id,
                    resource_name=tags.get("Name", ""),
                    configuration=config,
                    tags=tags,
                )
            )
        return resources
