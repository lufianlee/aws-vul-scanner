"""Synthetic AWS environment fixtures (CloudGoat-style).

Each builder returns ``Resource`` objects shaped exactly like the collectors
produce, so the attack-path engine is exercised end-to-end against known-good
and known-vulnerable configurations with deterministic expected outputs.
"""

from __future__ import annotations

from typing import Any

from aws_vul_scanner.models import Resource

ACCOUNT = "111111111111"
REGION = "us-east-1"


def _res(service: str, rtype: str, rid: str, name: str, config: dict[str, Any]) -> Resource:
    return Resource(
        account_id=ACCOUNT,
        region=REGION,
        service=service,
        resource_type=rtype,
        resource_id=rid,
        resource_name=name,
        configuration=config,
    )


# --- IAM ---------------------------------------------------------------
def iam_user(
    name: str,
    attached: list[tuple[str, str]] | None = None,
    inline: dict[str, dict] | None = None,
    groups: list[str] | None = None,
) -> Resource:
    arn = f"arn:aws:iam::{ACCOUNT}:user/{name}"
    return _res(
        "iam", "user", arn, name,
        {
            "user_name": name,
            "arn": arn,
            "attached_policies": [{"policy_name": n, "policy_arn": a} for n, a in (attached or [])],
            "inline_policies": [{"policy_name": n, "policy_document": d} for n, d in (inline or {}).items()],
            "groups": groups or [],
        },
    )


def iam_role(
    name: str,
    trust: dict,
    attached: list[tuple[str, str]] | None = None,
    inline: dict[str, dict] | None = None,
) -> Resource:
    arn = f"arn:aws:iam::{ACCOUNT}:role/{name}"
    return _res(
        "iam", "role", arn, name,
        {
            "role_name": name,
            "arn": arn,
            "assume_role_policy_document": trust,
            "attached_policies": [{"policy_name": n, "policy_arn": a} for n, a in (attached or [])],
            "inline_policies": [{"policy_name": n, "policy_document": d} for n, d in (inline or {}).items()],
        },
    )


def iam_policy(name: str, document: dict) -> Resource:
    arn = f"arn:aws:iam::{ACCOUNT}:policy/{name}"
    return _res("iam", "policy", arn, name, {"policy_name": name, "arn": arn, "policy_document": document})


def iam_group(
    name: str,
    attached: list[tuple[str, str]] | None = None,
    inline: dict[str, dict] | None = None,
    members: list[str] | None = None,
) -> Resource:
    arn = f"arn:aws:iam::{ACCOUNT}:group/{name}"
    return _res(
        "iam", "group", arn, name,
        {
            "group_name": name,
            "arn": arn,
            "attached_policies": [{"policy_name": n, "policy_arn": a} for n, a in (attached or [])],
            "inline_policies": [{"policy_name": n, "policy_document": d} for n, d in (inline or {}).items()],
            "members": members or [],
        },
    )


# --- policy document helpers -------------------------------------------
def allow(actions, resource="*") -> dict:
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resource}]}


ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


def trust_service(service: str) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ],
    }


def trust_principal(arn: str, condition: dict | None = None) -> dict:
    stmt: dict[str, Any] = {"Effect": "Allow", "Principal": {"AWS": arn}, "Action": "sts:AssumeRole"}
    if condition:
        stmt["Condition"] = condition
    return {"Version": "2012-10-17", "Statement": [stmt]}


# --- EC2 ---------------------------------------------------------------
def ec2_instance(
    iid: str,
    public_ip: str = "",
    sg_ids: list[str] | None = None,
    profile_role: str = "",
    imdsv1: bool = False,
) -> Resource:
    config: dict[str, Any] = {
        "instance_id": iid,
        "public_ip_address": public_ip,
        "security_groups": [{"group_id": s, "group_name": s} for s in (sg_ids or [])],
        "network_interfaces": [],
        "metadata_options": {"http_tokens": "optional" if imdsv1 else "required"},
    }
    if profile_role:
        config["iam_instance_profile"] = {
            "arn": f"arn:aws:iam::{ACCOUNT}:instance-profile/{profile_role}",
            "id": "AIPAEXAMPLE",
        }
    else:
        config["iam_instance_profile"] = None
    return _res("ec2", "instance", iid, iid, config)


def security_group(sg_id: str, world_open_ports: list[tuple[str, int, int]] | None = None) -> Resource:
    rules = []
    for proto, frm, to in world_open_ports or []:
        rules.append(
            {
                "ip_protocol": proto,
                "from_port": frm,
                "to_port": to,
                "ipv4_ranges": [{"cidr_ip": "0.0.0.0/0", "description": ""}],
                "ipv6_ranges": [],
                "prefix_list_ids": [],
                "user_id_group_pairs": [],
            }
        )
    return _res("ec2", "security_group", sg_id, sg_id, {"group_id": sg_id, "inbound_rules": rules, "outbound_rules": []})


# --- data sinks --------------------------------------------------------
def secret(name: str) -> Resource:
    arn = f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:{name}"
    return _res("secretsmanager", "secret", arn, name, {"arn": arn, "name": name})


def s3_bucket(name: str, public: bool = False) -> Resource:
    arn = f"arn:aws:s3:::{name}"
    if public:
        config = {
            "bucket_name": name,
            "public_access_block": None,
            "acl": {"grants": [{"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"}}]},
            "policy": None,
        }
    else:
        config = {
            "bucket_name": name,
            "public_access_block": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
            "acl": {"grants": []},
            "policy": None,
        }
    return _res("s3", "bucket", arn, name, config)


def lambda_fn(name: str, role_arn: str, url_auth: str | None = None) -> Resource:
    arn = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{name}"
    config: dict[str, Any] = {"function_name": name, "arn": arn, "role": role_arn}
    if url_auth is not None:
        config["function_url_config"] = {"auth_type": url_auth}
    return _res("lambda", "function", arn, name, config)


def dynamodb_table(name: str) -> Resource:
    arn = f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/{name}"
    return _res("dynamodb", "table", arn, name, {"arn": arn})
