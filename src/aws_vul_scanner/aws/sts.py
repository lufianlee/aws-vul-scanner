from __future__ import annotations

import boto3
import structlog

from aws_vul_scanner.exceptions import SessionError

logger = structlog.get_logger()


def assume_role(
    source_session: boto3.Session,
    account_id: str,
    role_name: str,
    session_name: str = "aws-vul-scanner",
) -> boto3.Session:
    sts = source_session.client("sts")
    role_arn = f"arn:aws:iam::{account_id}:role/{role_name}"
    try:
        resp = sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name)
        creds = resp["Credentials"]
        logger.info("assumed_role", account_id=account_id, role=role_name)
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )
    except Exception as e:
        raise SessionError(account_id, f"Failed to assume role {role_name}: {e}") from e
