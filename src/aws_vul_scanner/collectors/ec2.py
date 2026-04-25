"""EC2 resource collector -- regional service.

Collects instances, security groups, EBS volumes, EBS snapshots, AMIs, and
Elastic IPs with full configuration needed for LLM vulnerability analysis.
"""

from __future__ import annotations

import base64
from typing import Any

from botocore.exceptions import ClientError

from aws_vul_scanner.collectors import register_collector
from aws_vul_scanner.collectors.base import BaseCollector
from aws_vul_scanner.models import Resource
from aws_vul_scanner.utils.pagination import paginate


@register_collector
class EC2Collector(BaseCollector):
    service_name = "ec2"

    def collect(self) -> list[Resource]:
        resources: list[Resource] = []
        for region in self.regions:
            try:
                client = self._get_client("ec2", region=region)
                resources.extend(self._collect_instances(client, region))
                resources.extend(self._collect_security_groups(client, region))
                resources.extend(self._collect_volumes(client, region))
                resources.extend(self._collect_snapshots(client, region))
                resources.extend(self._collect_amis(client, region))
                resources.extend(self._collect_eips(client, region))
            except ClientError as exc:
                self.logger.warning("ec2_region_failed", region=region, error=str(exc))

        self.logger.info("ec2_collection_complete", resource_count=len(resources))
        return resources

    # ------------------------------------------------------------------
    # Instances
    # ------------------------------------------------------------------

    def _collect_instances(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            reservations = paginate(client, "describe_instances", "Reservations")
        except ClientError as exc:
            self.logger.warning("ec2_describe_instances_failed", region=region, error=str(exc))
            return resources

        for reservation in reservations:
            for instance in reservation.get("Instances", []):
                instance_id = instance["InstanceId"]
                try:
                    config = self._enrich_instance(client, instance)
                    tags = self._parse_tags(instance.get("Tags"))
                    name = tags.get("Name", "")
                    resources.append(
                        self._build_resource(
                            region=region,
                            resource_type="instance",
                            resource_id=instance_id,
                            resource_name=name,
                            configuration=config,
                            tags=tags,
                        )
                    )
                except ClientError as exc:
                    self.logger.warning(
                        "ec2_instance_enrich_failed",
                        instance=instance_id,
                        error=str(exc),
                    )
        return resources

    def _enrich_instance(self, client: Any, instance: dict) -> dict[str, Any]:
        instance_id = instance["InstanceId"]
        config: dict[str, Any] = {
            "instance_id": instance_id,
            "instance_type": instance.get("InstanceType", ""),
            "state": instance.get("State", {}).get("Name", ""),
            "launch_time": str(instance.get("LaunchTime", "")),
            "platform": instance.get("Platform", "linux"),
            "architecture": instance.get("Architecture", ""),
            "image_id": instance.get("ImageId", ""),
            "key_name": instance.get("KeyName", ""),
            "subnet_id": instance.get("SubnetId", ""),
            "vpc_id": instance.get("VpcId", ""),
            "private_ip_address": instance.get("PrivateIpAddress", ""),
            "public_ip_address": instance.get("PublicIpAddress", ""),
            "private_dns_name": instance.get("PrivateDnsName", ""),
            "public_dns_name": instance.get("PublicDnsName", ""),
            "monitoring": instance.get("Monitoring", {}).get("State", ""),
            "ebs_optimized": instance.get("EbsOptimized", False),
            "source_dest_check": instance.get("SourceDestCheck", True),
            "ena_support": instance.get("EnaSupport", False),
        }

        # Security groups
        config["security_groups"] = [
            {"group_id": sg.get("GroupId", ""), "group_name": sg.get("GroupName", "")}
            for sg in instance.get("SecurityGroups", [])
        ]

        # Network interfaces
        config["network_interfaces"] = []
        for ni in instance.get("NetworkInterfaces", []):
            ni_info: dict[str, Any] = {
                "network_interface_id": ni.get("NetworkInterfaceId", ""),
                "subnet_id": ni.get("SubnetId", ""),
                "vpc_id": ni.get("VpcId", ""),
                "private_ip": ni.get("PrivateIpAddress", ""),
                "public_ip": ni.get("Association", {}).get("PublicIp", ""),
                "security_groups": [
                    {"group_id": sg.get("GroupId", ""), "group_name": sg.get("GroupName", "")}
                    for sg in ni.get("Groups", [])
                ],
            }
            config["network_interfaces"].append(ni_info)

        # IAM instance profile
        iam_profile = instance.get("IamInstanceProfile")
        config["iam_instance_profile"] = (
            {"arn": iam_profile.get("Arn", ""), "id": iam_profile.get("Id", "")}
            if iam_profile
            else None
        )

        # Metadata options
        metadata = instance.get("MetadataOptions", {})
        config["metadata_options"] = {
            "http_tokens": metadata.get("HttpTokens", ""),
            "http_put_response_hop_limit": metadata.get("HttpPutResponseHopLimit", 1),
            "http_endpoint": metadata.get("HttpEndpoint", ""),
            "instance_metadata_tags": metadata.get("InstanceMetadataTags", ""),
        }

        # Block device mappings (EBS volumes)
        config["block_device_mappings"] = []
        for bdm in instance.get("BlockDeviceMappings", []):
            ebs = bdm.get("Ebs", {})
            config["block_device_mappings"].append(
                {
                    "device_name": bdm.get("DeviceName", ""),
                    "volume_id": ebs.get("VolumeId", ""),
                    "status": ebs.get("Status", ""),
                    "attach_time": str(ebs.get("AttachTime", "")),
                    "delete_on_termination": ebs.get("DeleteOnTermination", False),
                }
            )

        # User data (best-effort, may be empty or inaccessible)
        try:
            ud_resp = client.describe_instance_attribute(
                InstanceId=instance_id, Attribute="userData"
            )
            user_data_b64 = ud_resp.get("UserData", {}).get("Value", "")
            if user_data_b64:
                try:
                    config["user_data"] = base64.b64decode(user_data_b64).decode(
                        "utf-8", errors="replace"
                    )
                except Exception:
                    config["user_data"] = user_data_b64
            else:
                config["user_data"] = None
        except ClientError:
            config["user_data"] = None

        return config

    # ------------------------------------------------------------------
    # Security Groups
    # ------------------------------------------------------------------

    def _collect_security_groups(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            sgs = paginate(client, "describe_security_groups", "SecurityGroups")
        except ClientError as exc:
            self.logger.warning(
                "ec2_describe_security_groups_failed", region=region, error=str(exc)
            )
            return resources

        for sg in sgs:
            sg_id = sg["GroupId"]
            tags = self._parse_tags(sg.get("Tags"))

            config: dict[str, Any] = {
                "group_id": sg_id,
                "group_name": sg.get("GroupName", ""),
                "description": sg.get("Description", ""),
                "vpc_id": sg.get("VpcId", ""),
                "owner_id": sg.get("OwnerId", ""),
                "inbound_rules": self._normalize_rules(sg.get("IpPermissions", [])),
                "outbound_rules": self._normalize_rules(sg.get("IpPermissionsEgress", [])),
            }

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="security_group",
                    resource_id=sg_id,
                    resource_name=sg.get("GroupName", ""),
                    configuration=config,
                    tags=tags,
                )
            )
        return resources

    @staticmethod
    def _normalize_rules(rules: list[dict]) -> list[dict[str, Any]]:
        """Flatten IP permission structures for easier LLM analysis."""
        normalized: list[dict[str, Any]] = []
        for rule in rules:
            entry: dict[str, Any] = {
                "ip_protocol": rule.get("IpProtocol", ""),
                "from_port": rule.get("FromPort"),
                "to_port": rule.get("ToPort"),
                "ipv4_ranges": [
                    {
                        "cidr_ip": r.get("CidrIp", ""),
                        "description": r.get("Description", ""),
                    }
                    for r in rule.get("IpRanges", [])
                ],
                "ipv6_ranges": [
                    {
                        "cidr_ipv6": r.get("CidrIpv6", ""),
                        "description": r.get("Description", ""),
                    }
                    for r in rule.get("Ipv6Ranges", [])
                ],
                "prefix_list_ids": [
                    p.get("PrefixListId", "") for p in rule.get("PrefixListIds", [])
                ],
                "user_id_group_pairs": [
                    {
                        "group_id": p.get("GroupId", ""),
                        "user_id": p.get("UserId", ""),
                        "vpc_id": p.get("VpcId", ""),
                        "description": p.get("Description", ""),
                    }
                    for p in rule.get("UserIdGroupPairs", [])
                ],
            }
            normalized.append(entry)
        return normalized

    # ------------------------------------------------------------------
    # EBS Volumes
    # ------------------------------------------------------------------

    def _collect_volumes(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            volumes = paginate(client, "describe_volumes", "Volumes")
        except ClientError as exc:
            self.logger.warning("ec2_describe_volumes_failed", region=region, error=str(exc))
            return resources

        for vol in volumes:
            vol_id = vol["VolumeId"]
            tags = self._parse_tags(vol.get("Tags"))

            config: dict[str, Any] = {
                "volume_id": vol_id,
                "volume_type": vol.get("VolumeType", ""),
                "size": vol.get("Size", 0),
                "state": vol.get("State", ""),
                "availability_zone": vol.get("AvailabilityZone", ""),
                "encrypted": vol.get("Encrypted", False),
                "kms_key_id": vol.get("KmsKeyId", ""),
                "iops": vol.get("Iops"),
                "throughput": vol.get("Throughput"),
                "snapshot_id": vol.get("SnapshotId", ""),
                "create_time": str(vol.get("CreateTime", "")),
                "attachments": [
                    {
                        "instance_id": a.get("InstanceId", ""),
                        "device": a.get("Device", ""),
                        "state": a.get("State", ""),
                        "delete_on_termination": a.get("DeleteOnTermination", False),
                    }
                    for a in vol.get("Attachments", [])
                ],
            }

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="volume",
                    resource_id=vol_id,
                    resource_name=tags.get("Name", ""),
                    configuration=config,
                    tags=tags,
                )
            )
        return resources

    # ------------------------------------------------------------------
    # EBS Snapshots
    # ------------------------------------------------------------------

    def _collect_snapshots(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            snapshots = paginate(
                client,
                "describe_snapshots",
                "Snapshots",
                OwnerIds=[self.account_id],
            )
        except ClientError as exc:
            self.logger.warning("ec2_describe_snapshots_failed", region=region, error=str(exc))
            return resources

        for snap in snapshots:
            snap_id = snap["SnapshotId"]
            tags = self._parse_tags(snap.get("Tags"))

            config: dict[str, Any] = {
                "snapshot_id": snap_id,
                "volume_id": snap.get("VolumeId", ""),
                "state": snap.get("State", ""),
                "encrypted": snap.get("Encrypted", False),
                "kms_key_id": snap.get("KmsKeyId", ""),
                "volume_size": snap.get("VolumeSize", 0),
                "start_time": str(snap.get("StartTime", "")),
                "description": snap.get("Description", ""),
                "owner_id": snap.get("OwnerId", ""),
            }

            # Check if snapshot is shared publicly
            try:
                attrs = client.describe_snapshot_attribute(
                    SnapshotId=snap_id, Attribute="createVolumePermission"
                )
                perms = attrs.get("CreateVolumePermissions", [])
                config["public"] = any(p.get("Group") == "all" for p in perms)
                config["create_volume_permissions"] = perms
            except ClientError as exc:
                self.logger.warning(
                    "ec2_snapshot_attrs_failed", snapshot=snap_id, error=str(exc)
                )

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="snapshot",
                    resource_id=snap_id,
                    resource_name=tags.get("Name", ""),
                    configuration=config,
                    tags=tags,
                )
            )
        return resources

    # ------------------------------------------------------------------
    # AMIs
    # ------------------------------------------------------------------

    def _collect_amis(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            images = client.describe_images(Owners=["self"]).get("Images", [])
        except ClientError as exc:
            self.logger.warning("ec2_describe_images_failed", region=region, error=str(exc))
            return resources

        for img in images:
            image_id = img["ImageId"]
            tags = self._parse_tags(img.get("Tags"))

            config: dict[str, Any] = {
                "image_id": image_id,
                "name": img.get("Name", ""),
                "description": img.get("Description", ""),
                "state": img.get("State", ""),
                "public": img.get("Public", False),
                "owner_id": img.get("OwnerId", ""),
                "creation_date": img.get("CreationDate", ""),
                "architecture": img.get("Architecture", ""),
                "platform": img.get("Platform", ""),
                "root_device_type": img.get("RootDeviceType", ""),
                "root_device_name": img.get("RootDeviceName", ""),
                "virtualization_type": img.get("VirtualizationType", ""),
                "ena_support": img.get("EnaSupport", False),
                "block_device_mappings": [
                    {
                        "device_name": b.get("DeviceName", ""),
                        "ebs": b.get("Ebs", {}),
                    }
                    for b in img.get("BlockDeviceMappings", [])
                ],
            }

            # Check launch permissions to detect public sharing
            try:
                lp_resp = client.describe_image_attribute(
                    ImageId=image_id, Attribute="launchPermission"
                )
                launch_perms = lp_resp.get("LaunchPermissions", [])
                config["launch_permissions"] = launch_perms
                config["publicly_shared"] = any(
                    p.get("Group") == "all" for p in launch_perms
                )
            except ClientError as exc:
                self.logger.warning(
                    "ec2_ami_attrs_failed", image=image_id, error=str(exc)
                )

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="ami",
                    resource_id=image_id,
                    resource_name=img.get("Name", ""),
                    configuration=config,
                    tags=tags,
                )
            )
        return resources

    # ------------------------------------------------------------------
    # Elastic IPs
    # ------------------------------------------------------------------

    def _collect_eips(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            eips = client.describe_addresses().get("Addresses", [])
        except ClientError as exc:
            self.logger.warning("ec2_describe_addresses_failed", region=region, error=str(exc))
            return resources

        for eip in eips:
            alloc_id = eip.get("AllocationId", eip.get("PublicIp", ""))
            tags = self._parse_tags(eip.get("Tags"))

            config: dict[str, Any] = {
                "allocation_id": alloc_id,
                "public_ip": eip.get("PublicIp", ""),
                "association_id": eip.get("AssociationId", ""),
                "domain": eip.get("Domain", ""),
                "instance_id": eip.get("InstanceId", ""),
                "network_interface_id": eip.get("NetworkInterfaceId", ""),
                "private_ip_address": eip.get("PrivateIpAddress", ""),
                "network_border_group": eip.get("NetworkBorderGroup", ""),
                "is_associated": bool(eip.get("AssociationId")),
            }

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="elastic_ip",
                    resource_id=alloc_id,
                    resource_name=eip.get("PublicIp", ""),
                    configuration=config,
                    tags=tags,
                )
            )
        return resources
