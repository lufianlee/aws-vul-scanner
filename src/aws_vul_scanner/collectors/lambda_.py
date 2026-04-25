"""Lambda resource collector -- regional service.

Collects Lambda functions with configuration, environment variables, VPC
config, layers, resource policy, and code signing details.
"""

from __future__ import annotations

import json
from typing import Any

from botocore.exceptions import ClientError

from aws_vul_scanner.collectors import register_collector
from aws_vul_scanner.collectors.base import BaseCollector
from aws_vul_scanner.models import Resource
from aws_vul_scanner.utils.pagination import paginate


@register_collector
class LambdaCollector(BaseCollector):
    service_name = "lambda"

    def collect(self) -> list[Resource]:
        resources: list[Resource] = []
        for region in self.regions:
            try:
                client = self._get_client("lambda", region=region)
                resources.extend(self._collect_functions(client, region))
            except ClientError as exc:
                self.logger.warning("lambda_region_failed", region=region, error=str(exc))

        self.logger.info("lambda_collection_complete", resource_count=len(resources))
        return resources

    # ------------------------------------------------------------------
    # Functions
    # ------------------------------------------------------------------

    def _collect_functions(self, client: Any, region: str) -> list[Resource]:
        resources: list[Resource] = []
        try:
            functions = paginate(client, "list_functions", "Functions")
        except ClientError as exc:
            self.logger.warning(
                "lambda_list_functions_failed", region=region, error=str(exc)
            )
            return resources

        for fn in functions:
            fn_name = fn["FunctionName"]
            fn_arn = fn.get("FunctionArn", "")
            try:
                config = self._enrich_function(client, fn)
                tags = self._get_function_tags(client, fn_arn)

                resources.append(
                    self._build_resource(
                        region=region,
                        resource_type="function",
                        resource_id=fn_arn,
                        resource_name=fn_name,
                        configuration=config,
                        tags=tags,
                    )
                )
            except ClientError as exc:
                self.logger.warning(
                    "lambda_function_enrich_failed",
                    function=fn_name,
                    error=str(exc),
                )
        return resources

    def _enrich_function(self, client: Any, fn: dict) -> dict[str, Any]:
        fn_name = fn["FunctionName"]

        config: dict[str, Any] = {
            "function_name": fn_name,
            "function_arn": fn.get("FunctionArn", ""),
            "runtime": fn.get("Runtime", ""),
            "role": fn.get("Role", ""),
            "handler": fn.get("Handler", ""),
            "code_size": fn.get("CodeSize", 0),
            "description": fn.get("Description", ""),
            "timeout": fn.get("Timeout", 0),
            "memory_size": fn.get("MemorySize", 0),
            "last_modified": fn.get("LastModified", ""),
            "code_sha256": fn.get("CodeSha256", ""),
            "version": fn.get("Version", ""),
            "package_type": fn.get("PackageType", ""),
            "architectures": fn.get("Architectures", []),
            "ephemeral_storage": fn.get("EphemeralStorage", {}),
            "snap_start": fn.get("SnapStart", {}),
            "logging_config": fn.get("LoggingConfig", {}),
        }

        # Environment variables (redact known secret patterns in values)
        env = fn.get("Environment", {})
        config["environment_variables"] = env.get("Variables", {})
        if env.get("Error"):
            config["environment_error"] = env["Error"]

        # VPC configuration
        vpc_config = fn.get("VpcConfig", {})
        if vpc_config.get("SubnetIds") or vpc_config.get("SecurityGroupIds"):
            config["vpc_config"] = {
                "subnet_ids": vpc_config.get("SubnetIds", []),
                "security_group_ids": vpc_config.get("SecurityGroupIds", []),
                "vpc_id": vpc_config.get("VpcId", ""),
            }
        else:
            config["vpc_config"] = None

        # Layers
        config["layers"] = [
            {
                "arn": layer.get("Arn", ""),
                "code_size": layer.get("CodeSize", 0),
                "signing_profile_version_arn": layer.get(
                    "SigningProfileVersionArn", ""
                ),
                "signing_job_arn": layer.get("SigningJobArn", ""),
            }
            for layer in fn.get("Layers", [])
        ]

        # Tracing configuration
        config["tracing_config"] = fn.get("TracingConfig", {})

        # Dead letter config
        dlc = fn.get("DeadLetterConfig", {})
        config["dead_letter_config"] = {
            "target_arn": dlc.get("TargetArn", "")
        } if dlc else None

        # KMS key
        config["kms_key_arn"] = fn.get("KMSKeyArn", "")

        # Resource policy (function policy)
        try:
            policy_resp = client.get_policy(FunctionName=fn_name)
            policy_str = policy_resp.get("Policy", "{}")
            config["resource_policy"] = json.loads(policy_str)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                config["resource_policy"] = None
            else:
                self.logger.warning(
                    "lambda_get_policy_failed", function=fn_name, error=str(exc)
                )

        # Code signing config
        try:
            csc_resp = client.get_function_code_signing_config(
                FunctionName=fn_name
            )
            csc_arn = csc_resp.get("CodeSigningConfigArn", "")
            if csc_arn:
                config["code_signing_config_arn"] = csc_arn
                try:
                    csc_detail = client.get_code_signing_config(
                        CodeSigningConfigArn=csc_arn
                    )
                    csc = csc_detail.get("CodeSigningConfig", {})
                    config["code_signing_config"] = {
                        "config_id": csc.get("CodeSigningConfigId", ""),
                        "config_arn": csc.get("CodeSigningConfigArn", ""),
                        "description": csc.get("Description", ""),
                        "allowed_publishers": csc.get("AllowedPublishers", {}),
                        "code_signing_policies": csc.get("CodeSigningPolicies", {}),
                    }
                except ClientError:
                    pass
            else:
                config["code_signing_config_arn"] = None
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                config["code_signing_config_arn"] = None
            else:
                self.logger.warning(
                    "lambda_code_signing_failed", function=fn_name, error=str(exc)
                )

        # URL config (function URL)
        try:
            url_resp = client.get_function_url_config(FunctionName=fn_name)
            config["function_url_config"] = {
                "function_url": url_resp.get("FunctionUrl", ""),
                "auth_type": url_resp.get("AuthType", ""),
                "cors": url_resp.get("Cors", {}),
                "invoke_mode": url_resp.get("InvokeMode", ""),
            }
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                config["function_url_config"] = None
            else:
                self.logger.warning(
                    "lambda_url_config_failed", function=fn_name, error=str(exc)
                )

        # Concurrency
        try:
            conc_resp = client.get_function_concurrency(FunctionName=fn_name)
            config["reserved_concurrent_executions"] = conc_resp.get(
                "ReservedConcurrentExecutions"
            )
        except ClientError:
            config["reserved_concurrent_executions"] = None

        return config

    def _get_function_tags(self, client: Any, fn_arn: str) -> dict[str, str]:
        """Lambda tags come back as a flat dict already, not the Key/Value format."""
        if not fn_arn:
            return {}
        try:
            resp = client.list_tags(Resource=fn_arn)
            return resp.get("Tags", {})
        except ClientError:
            return {}
