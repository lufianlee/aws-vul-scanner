"""Network exposure analysis.

Determines which compute and data resources are reachable from the public
internet and wires an ``INTERNET`` source node to them.  Exposure requires
*both* a public network position and a permissive ingress path:

* EC2 instance: has a public IP **and** a security group whose inbound rules
  admit ``0.0.0.0/0`` (or ``::/0``) on some port.
* Lambda: a function URL with ``AuthType == NONE`` (unauthenticated invoke).
* RDS: ``PubliclyAccessible`` **and** an attached security group open to the
  world.
* S3: a bucket that is public via ACL, bucket policy, or a disabled public
  access block.

Security groups are indexed by group id so instance/database ingress can be
evaluated against the actual referenced groups.
"""

from __future__ import annotations

from typing import Any

from aws_vul_scanner.graph.model import Edge, EdgeKind, InfraGraph, Node, NodeKind
from aws_vul_scanner.models import Resource

INTERNET_NODE_ID = "internet:0.0.0.0/0"
_WORLD_CIDRS = {"0.0.0.0/0", "::/0"}


class NetworkAnalyzer:
    def __init__(self, graph: InfraGraph, resources: list[Resource]) -> None:
        self._graph = graph
        self._resources = resources
        self._sg_by_id: dict[str, dict[str, Any]] = {}
        for r in resources:
            if r.service == "ec2" and r.resource_type == "security_group":
                self._sg_by_id[r.resource_id] = r.configuration

    def analyze(self) -> None:
        self._ensure_internet_node()
        for r in self._resources:
            if r.service == "ec2" and r.resource_type == "instance":
                self._analyze_instance(r)
            elif r.service == "lambda" and r.resource_type == "function":
                self._analyze_function_url(r)
            elif r.service == "rds" and r.resource_type == "db_instance":
                self._analyze_rds(r)
            elif r.service == "s3" and r.resource_type == "bucket":
                self._analyze_bucket(r)

    def _ensure_internet_node(self) -> None:
        self._graph.add_node(
            Node(id=INTERNET_NODE_ID, kind=NodeKind.INTERNET, name="Internet (0.0.0.0/0)")
        )

    # ------------------------------------------------------------------
    @staticmethod
    def _rule_is_world_open(rule: dict[str, Any]) -> bool:
        for r in rule.get("ipv4_ranges", []) or []:
            if r.get("cidr_ip") in _WORLD_CIDRS:
                return True
        for r in rule.get("ipv6_ranges", []) or []:
            if r.get("cidr_ipv6") in _WORLD_CIDRS:
                return True
        return False

    def _open_ports(self, sg_ids: list[str]) -> list[str]:
        ports: list[str] = []
        for sg_id in sg_ids:
            cfg = self._sg_by_id.get(sg_id)
            if not cfg:
                continue
            for rule in cfg.get("inbound_rules", []) or []:
                if not self._rule_is_world_open(rule):
                    continue
                proto = rule.get("ip_protocol", "")
                if proto in ("-1", -1):
                    ports.append("ALL")
                    continue
                frm, to = rule.get("from_port"), rule.get("to_port")
                if frm is None:
                    ports.append(f"{proto}:all")
                elif frm == to:
                    ports.append(f"{proto}:{frm}")
                else:
                    ports.append(f"{proto}:{frm}-{to}")
        return ports

    def _instance_sg_ids(self, config: dict[str, Any]) -> list[str]:
        ids = [sg.get("group_id", "") for sg in config.get("security_groups", []) or []]
        for ni in config.get("network_interfaces", []) or []:
            ids.extend(sg.get("group_id", "") for sg in ni.get("security_groups", []) or [])
        return [i for i in dict.fromkeys(ids) if i]

    @staticmethod
    def _instance_public_ip(config: dict[str, Any]) -> str:
        if config.get("public_ip_address"):
            return str(config["public_ip_address"])
        for ni in config.get("network_interfaces", []) or []:
            if ni.get("public_ip"):
                return str(ni["public_ip"])
        return ""

    def _analyze_instance(self, r: Resource) -> None:
        node = self._graph.get_node(r.resource_id)
        if node is None:
            return
        public_ip = self._instance_public_ip(r.configuration)
        if not public_ip:
            return
        sg_ids = self._instance_sg_ids(r.configuration)
        ports = self._open_ports(sg_ids)
        if not ports:
            return
        # IMDSv1 makes the instance role trivially stealable via SSRF/RCE.
        meta = r.configuration.get("metadata_options", {}) or {}
        imdsv1 = str(meta.get("http_tokens", "")).lower() != "required"
        node.attrs["is_public"] = True
        node.attrs["open_ports"] = ports
        node.attrs["imdsv1"] = imdsv1
        self._graph.add_edge(
            Edge(
                src=INTERNET_NODE_ID,
                dst=r.resource_id,
                kind=EdgeKind.NETWORK_REACHABLE,
                technique="public-ip+open-sg",
                rationale=(
                    f"Instance has public IP {public_ip} with world-open ports "
                    f"{', '.join(ports)}"
                    + ("; IMDSv1 enabled (role credentials stealable)" if imdsv1 else "")
                ),
                mitre="T1190",
                attrs={"ports": ports, "imdsv1": imdsv1},
            )
        )

    def _analyze_function_url(self, r: Resource) -> None:
        node = self._graph.get_node(r.resource_id)
        if node is None:
            return
        url_cfg = r.configuration.get("function_url_config")
        if not url_cfg:
            return
        auth = str(url_cfg.get("auth_type", "")).upper()
        if auth != "NONE":
            return
        node.attrs["is_public"] = True
        self._graph.add_edge(
            Edge(
                src=INTERNET_NODE_ID,
                dst=r.resource_id,
                kind=EdgeKind.NETWORK_REACHABLE,
                technique="lambda-function-url-no-auth",
                rationale="Lambda Function URL is configured with AuthType=NONE (public invoke)",
                mitre="T1190",
            )
        )

    def _analyze_rds(self, r: Resource) -> None:
        node = self._graph.get_node(r.resource_id)
        if node is None:
            return
        if not r.configuration.get("publicly_accessible"):
            return
        sg_ids = [
            sg.get("vpc_security_group_id", "")
            for sg in r.configuration.get("vpc_security_groups", []) or []
        ]
        ports = self._open_ports([i for i in sg_ids if i])
        # Even without a collected SG match, PubliclyAccessible is itself the
        # exposure flag; record it, noting whether an open SG was confirmed.
        node.attrs["is_public"] = True
        self._graph.add_edge(
            Edge(
                src=INTERNET_NODE_ID,
                dst=r.resource_id,
                kind=EdgeKind.EXPOSES,
                technique="rds-publicly-accessible",
                rationale=(
                    "RDS instance is PubliclyAccessible"
                    + (f" with world-open ports {', '.join(ports)}" if ports else "")
                ),
                mitre="T1190",
                attrs={"open_ports_confirmed": bool(ports)},
            )
        )

    def _analyze_bucket(self, r: Resource) -> None:
        node = self._graph.get_node(r.resource_id)
        if node is None:
            return
        if not self._bucket_is_public(r.configuration):
            return
        node.attrs["is_public"] = True
        self._graph.add_edge(
            Edge(
                src=INTERNET_NODE_ID,
                dst=r.resource_id,
                kind=EdgeKind.EXPOSES,
                technique="public-s3-bucket",
                rationale="S3 bucket is publicly accessible (ACL, policy, or disabled public access block)",
                mitre="T1530",
            )
        )

    @staticmethod
    def _bucket_is_public(config: dict[str, Any]) -> bool:
        # Public Access Block fully on => not public regardless of ACL/policy.
        pab = config.get("public_access_block")
        pab_fully_blocking = isinstance(pab, dict) and all(
            pab.get(k)
            for k in (
                "BlockPublicAcls",
                "IgnorePublicAcls",
                "BlockPublicPolicy",
                "RestrictPublicBuckets",
            )
        )
        if pab_fully_blocking:
            return False

        # Public ACL grant (AllUsers / AuthenticatedUsers).
        acl = config.get("acl") or {}
        for grant in acl.get("grants", []) or []:
            uri = str(grant.get("Grantee", {}).get("URI", ""))
            if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                return True

        # Bucket policy allowing a wildcard principal.
        policy = config.get("policy")
        if isinstance(policy, dict):
            for stmt in _as_statements(policy):
                if str(stmt.get("Effect")) != "Allow":
                    continue
                principal = stmt.get("Principal")
                if principal == "*" or (
                    isinstance(principal, dict) and principal.get("AWS") == "*"
                ):
                    return True
        return False


def _as_statements(policy: dict[str, Any]) -> list[dict[str, Any]]:
    stmt = policy.get("Statement", [])
    if isinstance(stmt, dict):
        return [stmt]
    return [s for s in stmt if isinstance(s, dict)]
