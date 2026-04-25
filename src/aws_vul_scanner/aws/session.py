from __future__ import annotations

import boto3
import structlog

from aws_vul_scanner.aws.organizations import list_accounts
from aws_vul_scanner.aws.sts import assume_role
from aws_vul_scanner.config import Settings

logger = structlog.get_logger()


class SessionFactory:
    def __init__(self, settings: Settings):
        self.settings = settings
        self._base_session = self._create_base_session()
        self._cache: dict[str, boto3.Session] = {}

    def _create_base_session(self) -> boto3.Session:
        kwargs: dict = {}
        if self.settings.aws_profile:
            kwargs["profile_name"] = self.settings.aws_profile
        if self.settings.aws_region:
            kwargs["region_name"] = self.settings.aws_region
        return boto3.Session(**kwargs)

    @property
    def base_session(self) -> boto3.Session:
        return self._base_session

    def get_session(self, account_id: str | None = None) -> boto3.Session:
        if account_id is None:
            return self._base_session
        if account_id in self._cache:
            return self._cache[account_id]
        session = assume_role(
            self._base_session,
            account_id,
            self.settings.org_role_name,
        )
        self._cache[account_id] = session
        return session

    def get_account_ids(self) -> list[str]:
        if self.settings.mode == "single":
            sts = self._base_session.client("sts")
            identity = sts.get_caller_identity()
            return [identity["Account"]]
        accounts = list_accounts(self._base_session)
        return [a["id"] for a in accounts]

    def get_org_accounts(self) -> list[dict]:
        return list_accounts(self._base_session)
