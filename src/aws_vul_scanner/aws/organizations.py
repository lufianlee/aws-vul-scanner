from __future__ import annotations

import boto3
import structlog

logger = structlog.get_logger()


def list_accounts(session: boto3.Session) -> list[dict]:
    client = session.client("organizations")
    accounts: list[dict] = []
    paginator = client.get_paginator("list_accounts")
    for page in paginator.paginate():
        for acct in page["Accounts"]:
            if acct["Status"] == "ACTIVE":
                accounts.append(
                    {
                        "id": acct["Id"],
                        "name": acct["Name"],
                        "email": acct["Email"],
                        "status": acct["Status"],
                    }
                )
    logger.info("listed_org_accounts", count=len(accounts))
    return accounts
