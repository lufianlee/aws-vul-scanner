"""AWS GuardDuty resource collector."""

from __future__ import annotations

from botocore.exceptions import ClientError

from aws_vul_scanner.collectors import register_collector
from aws_vul_scanner.collectors.base import BaseCollector
from aws_vul_scanner.models import Resource


@register_collector
class GuardDutyCollector(BaseCollector):
    service_name = "guardduty"

    def collect(self) -> list[Resource]:
        resources: list[Resource] = []
        for region in self.regions:
            try:
                resources.extend(self._collect_detectors(region))
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_collect_guardduty_detectors",
                    region=region,
                    error=str(exc),
                )
        return resources

    def _collect_detectors(self, region: str) -> list[Resource]:
        resources: list[Resource] = []
        client = self._get_client("guardduty", region)

        paginator = client.get_paginator("list_detectors")
        for page in paginator.paginate():
            for detector_id in page.get("DetectorIds", []):
                try:
                    desc_resp = client.get_detector(DetectorId=detector_id)
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_describe_detector",
                        detector_id=detector_id,
                        region=region,
                        error=str(exc),
                    )
                    continue

                configuration: dict = {
                    "detector_id": detector_id,
                    "status": desc_resp.get("Status", ""),
                    "service_role": desc_resp.get("ServiceRole", ""),
                    "finding_publishing_frequency": desc_resp.get(
                        "FindingPublishingFrequency", ""
                    ),
                    "created_at": desc_resp.get("CreatedAt", ""),
                    "updated_at": desc_resp.get("UpdatedAt", ""),
                    "data_sources": desc_resp.get("DataSources", {}),
                    "features": desc_resp.get("Features", []),
                }

                # Get member accounts count
                try:
                    members_resp = client.list_members(
                        DetectorId=detector_id,
                        OnlyAssociated="true",
                    )
                    configuration["member_accounts_count"] = len(
                        members_resp.get("Members", [])
                    )
                    configuration["members"] = [
                        {
                            "account_id": m.get("AccountId", ""),
                            "email": m.get("Email", ""),
                            "relationship_status": m.get(
                                "RelationshipStatus", ""
                            ),
                            "invited_at": m.get("InvitedAt", ""),
                            "updated_at": m.get("UpdatedAt", ""),
                        }
                        for m in members_resp.get("Members", [])
                    ]
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_list_guardduty_members",
                        detector_id=detector_id,
                        error=str(exc),
                    )
                    configuration["member_accounts_count"] = 0
                    configuration["members"] = []

                # Get administrator/master account info
                try:
                    admin_resp = client.get_administrator_account(
                        DetectorId=detector_id
                    )
                    admin = admin_resp.get("Administrator", {})
                    configuration["administrator_account"] = {
                        "account_id": admin.get("AccountId", ""),
                        "invitation_id": admin.get("InvitationId", ""),
                        "relationship_status": admin.get(
                            "RelationshipStatus", ""
                        ),
                        "invited_at": admin.get("InvitedAt", ""),
                    }
                except ClientError:
                    # May fail if this account is the administrator or standalone
                    configuration["administrator_account"] = None

                # Get IP sets
                try:
                    ip_sets_resp = client.list_ip_sets(
                        DetectorId=detector_id
                    )
                    ip_set_ids = ip_sets_resp.get("IpSetIds", [])
                    ip_sets = []
                    for ip_set_id in ip_set_ids:
                        try:
                            ip_set_resp = client.get_ip_set(
                                DetectorId=detector_id,
                                IpSetId=ip_set_id,
                            )
                            ip_sets.append({
                                "id": ip_set_id,
                                "name": ip_set_resp.get("Name", ""),
                                "format": ip_set_resp.get("Format", ""),
                                "location": ip_set_resp.get("Location", ""),
                                "status": ip_set_resp.get("Status", ""),
                            })
                        except ClientError:
                            pass
                    configuration["ip_sets"] = ip_sets
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_list_ip_sets",
                        detector_id=detector_id,
                        error=str(exc),
                    )
                    configuration["ip_sets"] = []

                # Get threat intel sets
                try:
                    threat_resp = client.list_threat_intel_sets(
                        DetectorId=detector_id
                    )
                    threat_set_ids = threat_resp.get("ThreatIntelSetIds", [])
                    threat_sets = []
                    for threat_set_id in threat_set_ids:
                        try:
                            ts_resp = client.get_threat_intel_set(
                                DetectorId=detector_id,
                                ThreatIntelSetId=threat_set_id,
                            )
                            threat_sets.append({
                                "id": threat_set_id,
                                "name": ts_resp.get("Name", ""),
                                "format": ts_resp.get("Format", ""),
                                "location": ts_resp.get("Location", ""),
                                "status": ts_resp.get("Status", ""),
                            })
                        except ClientError:
                            pass
                    configuration["threat_intel_sets"] = threat_sets
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_list_threat_intel_sets",
                        detector_id=detector_id,
                        error=str(exc),
                    )
                    configuration["threat_intel_sets"] = []

                # Get publishing destination
                try:
                    dest_resp = client.list_publishing_destinations(
                        DetectorId=detector_id
                    )
                    configuration["publishing_destinations"] = [
                        {
                            "destination_id": d.get("DestinationId", ""),
                            "destination_type": d.get("DestinationType", ""),
                            "status": d.get("Status", ""),
                        }
                        for d in dest_resp.get("Destinations", [])
                    ]
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_list_publishing_destinations",
                        detector_id=detector_id,
                        error=str(exc),
                    )
                    configuration["publishing_destinations"] = []

                # Get coverage statistics
                try:
                    coverage_resp = client.get_coverage_statistics(
                        DetectorId=detector_id,
                        StatisticsType=["COUNT_BY_RESOURCE_TYPE"],
                    )
                    configuration["coverage_statistics"] = coverage_resp.get(
                        "CoverageStatistics", {}
                    )
                except ClientError:
                    configuration["coverage_statistics"] = {}

                tags = desc_resp.get("Tags", {})

                resources.append(
                    self._build_resource(
                        region=region,
                        resource_type="detector",
                        resource_id=detector_id,
                        resource_name=f"guardduty-{detector_id}",
                        configuration=configuration,
                        tags=tags,
                    )
                )

        return resources
