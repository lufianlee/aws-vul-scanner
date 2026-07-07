from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from pathlib import Path

import structlog

from aws_vul_scanner.aws.session import SessionFactory
from aws_vul_scanner.collectors import COLLECTOR_REGISTRY
from aws_vul_scanner.config import Settings
from aws_vul_scanner.exceptions import CollectorError, ScannerError
from aws_vul_scanner.exporters.csv_exporter import export_resources_csv
from aws_vul_scanner.exporters.html_exporter import export_html
from aws_vul_scanner.exporters.json_exporter import export_json
from aws_vul_scanner.exporters.s3_uploader import upload_directory_to_s3
from aws_vul_scanner.models import ScanResult

logger = structlog.get_logger()


class Scanner:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.session_factory = SessionFactory(settings)

    def _get_regions(self, regions: list[str] | None) -> list[str]:
        if regions:
            return regions
        ec2 = self.session_factory.base_session.client("ec2", region_name=self.settings.aws_region)
        resp = ec2.describe_regions(AllRegions=False)
        return [r["RegionName"] for r in resp["Regions"]]

    def _get_collectors(self, services: list[str] | None) -> list[type]:
        if services:
            selected = []
            for s in services:
                s = s.strip().lower()
                if s in COLLECTOR_REGISTRY:
                    selected.append(COLLECTOR_REGISTRY[s])
                else:
                    logger.warning("unknown_service", service=s, available=list(COLLECTOR_REGISTRY.keys()))
            return selected
        return list(COLLECTOR_REGISTRY.values())

    def collect_resources(
        self,
        result: ScanResult,
        regions: list[str],
        collector_classes: list[type],
    ) -> None:
        account_ids = result.accounts
        for account_id in account_ids:
            session = self.session_factory.get_session(
                account_id if self.settings.mode == "organization" else None
            )
            for cls in collector_classes:
                try:
                    collector = cls(session=session, account_id=account_id, regions=regions)
                    resources = collector.collect()
                    result.resources.extend(resources)
                    logger.info(
                        "collected",
                        service=cls.service_name,
                        account=account_id,
                        count=len(resources),
                    )
                except CollectorError as e:
                    logger.warning("collector_error", error=str(e))
                except Exception as e:
                    logger.warning("collector_unexpected_error", service=cls.service_name, error=str(e))

    async def analyze_resources(self, result: ScanResult) -> None:
        from aws_vul_scanner.analyzers.analyzer import ResourceAnalyzer
        from aws_vul_scanner.analyzers.attack_chain import AttackChainAnalyzer

        analyzer = ResourceAnalyzer(self.settings)
        findings = await analyzer.analyze(result.resources)
        result.findings.extend(findings)
        logger.info("analysis_complete", findings_count=len(findings))

        # 1) Deterministic attack-path graph engine (offline, always cheap).
        #    Runs on raw resource configuration, independent of LLM findings.
        deterministic: list = []
        if self.settings.enable_graph_engine:
            deterministic = self._run_graph_engine(result.resources)
            result.attack_chains.extend(deterministic)
            logger.info("graph_engine_complete", chains_count=len(deterministic))

        # 2) LLM correlation (Bedrock) as a complementary, creative pass.
        if findings and self.settings.enable_llm_chains:
            chain_analyzer = AttackChainAnalyzer(self.settings)
            llm_chains = await chain_analyzer.analyze(findings, result.resources)
            merged = self._merge_chains(deterministic, llm_chains)
            result.attack_chains.extend(merged)
            logger.info("attack_chain_analysis_complete", chains_count=len(merged))

    @staticmethod
    def _run_graph_engine(resources: list) -> list:
        from aws_vul_scanner.graph import AttackPathEngine

        try:
            return AttackPathEngine().analyze(resources)
        except Exception as exc:  # never let the engine sink a whole scan
            logger.warning("graph_engine_failed", error=str(exc))
            return []

    @staticmethod
    def _merge_chains(deterministic: list, llm_chains: list) -> list:
        """Keep LLM chains that don't duplicate a proven deterministic chain.

        Deterministic chains are authoritative (already added by the caller);
        an LLM chain that covers the same resource set and objective is dropped
        to avoid double-reporting the same path with lower confidence.
        """
        det_keys = {
            (c.objective, frozenset(c.affected_resources)) for c in deterministic
        }
        kept = []
        for c in llm_chains:
            key = (c.objective, frozenset(c.affected_resources))
            if key in det_keys:
                continue
            kept.append(c)
        return kept

    def run(
        self,
        regions: list[str] | None = None,
        services: list[str] | None = None,
        output_dir: str | Path = "reports",
        upload_s3: bool = False,
    ) -> ScanResult:
        result = ScanResult(
            mode=self.settings.mode,
            standards=self.settings.standards_list,
            status="running",
        )

        try:
            resolved_regions = self._get_regions(regions)
            result.regions = resolved_regions

            account_ids = self.session_factory.get_account_ids()
            result.accounts = account_ids

            collector_classes = self._get_collectors(services)
            result.services = [c.service_name for c in collector_classes]

            logger.info(
                "scan_started",
                scan_id=result.scan_id,
                mode=result.mode,
                accounts=len(account_ids),
                regions=len(resolved_regions),
                services=len(collector_classes),
            )

            self.collect_resources(result, resolved_regions, collector_classes)
            logger.info("collection_complete", total_resources=len(result.resources))

            asyncio.run(self.analyze_resources(result))

            output_path = Path(output_dir) / result.scan_id
            export_resources_csv(result, output_path)
            export_json(result, output_path / "findings.json")
            export_html(result, output_path / "report.html")
            logger.info("export_complete", output=str(output_path))

            if upload_s3 and self.settings.s3_bucket:
                uris = upload_directory_to_s3(
                    output_path,
                    self.settings,
                    result.scan_id,
                    self.session_factory.base_session,
                )
                logger.info("s3_upload_complete", uris=uris)

            result.status = "completed"
            result.completed_at = datetime.now(timezone.utc)

        except ScannerError as e:
            result.status = "failed"
            result.error_message = str(e)
            logger.error("scan_failed", error=str(e))
        except Exception as e:
            result.status = "failed"
            result.error_message = str(e)
            logger.error("scan_unexpected_failure", error=str(e))

        return result

    async def run_async(
        self,
        regions: list[str] | None = None,
        services: list[str] | None = None,
        output_dir: str | Path = "reports",
        upload_s3: bool = False,
    ) -> ScanResult:
        result = ScanResult(
            mode=self.settings.mode,
            standards=self.settings.standards_list,
            status="running",
        )

        try:
            resolved_regions = self._get_regions(regions)
            result.regions = resolved_regions

            account_ids = self.session_factory.get_account_ids()
            result.accounts = account_ids

            collector_classes = self._get_collectors(services)
            result.services = [c.service_name for c in collector_classes]

            await asyncio.to_thread(
                self.collect_resources, result, resolved_regions, collector_classes
            )

            await self.analyze_resources(result)

            output_path = Path(output_dir) / result.scan_id
            await asyncio.to_thread(export_resources_csv, result, output_path)
            await asyncio.to_thread(export_json, result, output_path / "findings.json")
            await asyncio.to_thread(export_html, result, output_path / "report.html")

            if upload_s3 and self.settings.s3_bucket:
                await asyncio.to_thread(
                    upload_directory_to_s3,
                    output_path,
                    self.settings,
                    result.scan_id,
                    self.session_factory.base_session,
                )

            result.status = "completed"
            result.completed_at = datetime.now(timezone.utc)

        except Exception as e:
            result.status = "failed"
            result.error_message = str(e)
            logger.error("scan_failed", error=str(e))

        return result
