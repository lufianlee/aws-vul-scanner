"""AWS Route53 resource collector (global service)."""

from __future__ import annotations

from botocore.exceptions import ClientError

from aws_vul_scanner.collectors import register_collector
from aws_vul_scanner.collectors.base import BaseCollector
from aws_vul_scanner.models import Resource


@register_collector
class Route53Collector(BaseCollector):
    service_name = "route53"

    @property
    def _is_global(self) -> bool:
        return True

    def collect(self) -> list[Resource]:
        resources: list[Resource] = []
        try:
            resources.extend(self._collect_hosted_zones())
        except ClientError as exc:
            self.logger.warning(
                "failed_to_collect_hosted_zones",
                error=str(exc),
            )
        return resources

    def _collect_hosted_zones(self) -> list[Resource]:
        resources: list[Resource] = []
        client = self._get_client("route53")

        paginator = client.get_paginator("list_hosted_zones")
        for page in paginator.paginate():
            for zone in page.get("HostedZones", []):
                zone_id = zone["Id"]
                # Zone ID from list_hosted_zones is in format /hostedzone/ZXXXXX
                zone_id_short = zone_id.split("/")[-1]
                zone_name = zone.get("Name", "")

                configuration: dict = {
                    "id": zone_id,
                    "id_short": zone_id_short,
                    "name": zone_name,
                    "caller_reference": zone.get("CallerReference", ""),
                    "config": zone.get("Config", {}),
                    "resource_record_set_count": zone.get(
                        "ResourceRecordSetCount", 0
                    ),
                    "linked_service": zone.get("LinkedService", {}),
                }

                # Get hosted zone detail (includes VPCs for private zones)
                try:
                    detail_resp = client.get_hosted_zone(Id=zone_id)
                    hz_detail = detail_resp.get("HostedZone", {})
                    configuration["private_zone"] = hz_detail.get("Config", {}).get(
                        "PrivateZone", False
                    )
                    configuration["vpcs"] = detail_resp.get("VPCs", [])
                    delegation_set = detail_resp.get("DelegationSet", {})
                    configuration["name_servers"] = delegation_set.get(
                        "NameServers", []
                    )
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_get_hosted_zone_detail",
                        zone=zone_name,
                        error=str(exc),
                    )

                # Get DNSSEC status
                try:
                    dnssec_resp = client.get_dnssec(HostedZoneId=zone_id_short)
                    configuration["dnssec_status"] = dnssec_resp.get(
                        "Status", {}
                    )
                    configuration["dnssec_key_signing_keys"] = dnssec_resp.get(
                        "KeySigningKeys", []
                    )
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_get_dnssec_status",
                        zone=zone_name,
                        error=str(exc),
                    )
                    configuration["dnssec_status"] = None
                    configuration["dnssec_key_signing_keys"] = []

                # Get query logging configuration
                try:
                    logging_resp = client.list_query_logging_configs(
                        HostedZoneId=zone_id_short
                    )
                    configuration["query_logging_configs"] = logging_resp.get(
                        "QueryLoggingConfigs", []
                    )
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_get_query_logging",
                        zone=zone_name,
                        error=str(exc),
                    )
                    configuration["query_logging_configs"] = []

                # Get record sets
                try:
                    configuration["record_sets"] = self._get_record_sets(
                        client, zone_id_short
                    )
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_get_record_sets",
                        zone=zone_name,
                        error=str(exc),
                    )
                    configuration["record_sets"] = []

                # Get tags
                tags: dict[str, str] = {}
                try:
                    tag_resp = client.list_tags_for_resource(
                        ResourceType="hostedzone",
                        ResourceId=zone_id_short,
                    )
                    resource_tag_set = tag_resp.get("ResourceTagSet", {})
                    tags = self._parse_tags(resource_tag_set.get("Tags", []))
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_get_zone_tags",
                        zone=zone_name,
                        error=str(exc),
                    )

                resources.append(
                    self._build_resource(
                        region="global",
                        resource_type="hosted_zone",
                        resource_id=zone_id_short,
                        resource_name=zone_name,
                        configuration=configuration,
                        tags=tags,
                    )
                )

        return resources

    def _get_record_sets(self, client, zone_id: str) -> list[dict]:
        record_sets: list[dict] = []
        paginator = client.get_paginator("list_resource_record_sets")
        for page in paginator.paginate(HostedZoneId=zone_id):
            for rs in page.get("ResourceRecordSets", []):
                record_sets.append({
                    "name": rs.get("Name", ""),
                    "type": rs.get("Type", ""),
                    "set_identifier": rs.get("SetIdentifier", ""),
                    "weight": rs.get("Weight"),
                    "region": rs.get("Region", ""),
                    "geo_location": rs.get("GeoLocation", {}),
                    "failover": rs.get("Failover", ""),
                    "multi_value_answer": rs.get("MultiValueAnswer"),
                    "ttl": rs.get("TTL"),
                    "resource_records": [
                        rr.get("Value", "")
                        for rr in rs.get("ResourceRecords", [])
                    ],
                    "alias_target": rs.get("AliasTarget", {}),
                    "health_check_id": rs.get("HealthCheckId", ""),
                    "traffic_policy_instance_id": rs.get(
                        "TrafficPolicyInstanceId", ""
                    ),
                    "cidr_routing_config": rs.get("CidrRoutingConfig", {}),
                })
        return record_sets
