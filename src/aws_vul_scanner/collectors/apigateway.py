"""AWS API Gateway resource collector (REST APIs + HTTP APIs)."""

from __future__ import annotations

from botocore.exceptions import ClientError

from aws_vul_scanner.collectors import register_collector
from aws_vul_scanner.collectors.base import BaseCollector
from aws_vul_scanner.models import Resource


@register_collector
class APIGatewayCollector(BaseCollector):
    service_name = "apigateway"

    def collect(self) -> list[Resource]:
        resources: list[Resource] = []
        for region in self.regions:
            try:
                resources.extend(self._collect_rest_apis(region))
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_collect_rest_apis",
                    region=region,
                    error=str(exc),
                )
            try:
                resources.extend(self._collect_http_apis(region))
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_collect_http_apis",
                    region=region,
                    error=str(exc),
                )
        return resources

    # -------------------------------------------------------------------------
    # REST APIs (API Gateway v1)
    # -------------------------------------------------------------------------

    def _collect_rest_apis(self, region: str) -> list[Resource]:
        resources: list[Resource] = []
        client = self._get_client("apigateway", region)

        paginator = client.get_paginator("get_rest_apis")
        for page in paginator.paginate():
            for api in page.get("items", []):
                api_id = api["id"]
                api_name = api.get("name", "")

                configuration: dict = {
                    "id": api_id,
                    "name": api_name,
                    "description": api.get("description", ""),
                    "created_date": (
                        api["createdDate"].isoformat()
                        if api.get("createdDate")
                        else None
                    ),
                    "version": api.get("version", ""),
                    "api_key_source": api.get("apiKeySource", ""),
                    "endpoint_configuration": api.get(
                        "endpointConfiguration", {}
                    ),
                    "policy": api.get("policy", ""),
                    "minimum_compression_size": api.get(
                        "minimumCompressionSize"
                    ),
                    "disable_execute_api_endpoint": api.get(
                        "disableExecuteApiEndpoint", False
                    ),
                    "root_resource_id": api.get("rootResourceId", ""),
                    "warnings": api.get("warnings", []),
                }

                # Get stages
                try:
                    configuration["stages"] = self._get_rest_api_stages(
                        client, api_id
                    )
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_get_rest_api_stages",
                        api=api_name,
                        error=str(exc),
                    )
                    configuration["stages"] = []

                # Get authorizers
                try:
                    configuration["authorizers"] = self._get_rest_api_authorizers(
                        client, api_id
                    )
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_get_rest_api_authorizers",
                        api=api_name,
                        error=str(exc),
                    )
                    configuration["authorizers"] = []

                # Get resources and methods
                try:
                    configuration["resources"] = self._get_rest_api_resources(
                        client, api_id
                    )
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_get_rest_api_resources",
                        api=api_name,
                        error=str(exc),
                    )
                    configuration["resources"] = []

                # Check WAF association
                try:
                    waf_client = self._get_client("wafv2", region)
                    # REST API stage ARN format:
                    # arn:aws:apigateway:{region}::/restapis/{api-id}/stages/{stage-name}
                    stages = configuration.get("stages", [])
                    waf_associations = []
                    for stage in stages:
                        stage_name = stage.get("stage_name", "")
                        stage_arn = (
                            f"arn:aws:apigateway:{region}::"
                            f"/restapis/{api_id}/stages/{stage_name}"
                        )
                        try:
                            waf_resp = waf_client.get_web_acl_for_resource(
                                ResourceArn=stage_arn
                            )
                            web_acl = waf_resp.get("WebACL")
                            if web_acl:
                                waf_associations.append({
                                    "stage": stage_name,
                                    "web_acl_arn": web_acl.get("ARN", ""),
                                    "web_acl_name": web_acl.get("Name", ""),
                                })
                        except ClientError:
                            pass
                    configuration["waf_associations"] = waf_associations
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_check_waf_association",
                        api=api_name,
                        error=str(exc),
                    )
                    configuration["waf_associations"] = []

                # Get tags
                tags: dict[str, str] = {}
                if api.get("tags"):
                    tags = api["tags"]

                resources.append(
                    self._build_resource(
                        region=region,
                        resource_type="rest_api",
                        resource_id=api_id,
                        resource_name=api_name,
                        configuration=configuration,
                        tags=tags,
                    )
                )

        return resources

    def _get_rest_api_stages(self, client, api_id: str) -> list[dict]:
        stages = []
        resp = client.get_stages(restApiId=api_id)
        for stage in resp.get("item", []):
            stages.append({
                "stage_name": stage.get("stageName", ""),
                "deployment_id": stage.get("deploymentId", ""),
                "description": stage.get("description", ""),
                "cache_cluster_enabled": stage.get(
                    "cacheClusterEnabled", False
                ),
                "cache_cluster_size": stage.get("cacheClusterSize", ""),
                "cache_cluster_status": stage.get("cacheClusterStatus", ""),
                "method_settings": stage.get("methodSettings", {}),
                "variables": stage.get("variables", {}),
                "documentation_version": stage.get(
                    "documentationVersion", ""
                ),
                "access_log_settings": stage.get("accessLogSettings", {}),
                "canary_settings": stage.get("canarySettings", {}),
                "tracing_enabled": stage.get("tracingEnabled", False),
                "web_acl_arn": stage.get("webAclArn", ""),
                "tags": stage.get("tags", {}),
                "created_date": (
                    stage["createdDate"].isoformat()
                    if stage.get("createdDate")
                    else None
                ),
                "last_updated_date": (
                    stage["lastUpdatedDate"].isoformat()
                    if stage.get("lastUpdatedDate")
                    else None
                ),
            })
        return stages

    def _get_rest_api_authorizers(self, client, api_id: str) -> list[dict]:
        authorizers = []
        resp = client.get_authorizers(restApiId=api_id)
        for auth in resp.get("items", []):
            authorizers.append({
                "id": auth.get("id", ""),
                "name": auth.get("name", ""),
                "type": auth.get("type", ""),
                "provider_arns": auth.get("providerARNs", []),
                "auth_type": auth.get("authType", ""),
                "authorizer_uri": auth.get("authorizerUri", ""),
                "authorizer_credentials": auth.get(
                    "authorizerCredentials", ""
                ),
                "identity_source": auth.get("identitySource", ""),
                "identity_validation_expression": auth.get(
                    "identityValidationExpression", ""
                ),
                "authorizer_result_ttl_in_seconds": auth.get(
                    "authorizerResultTtlInSeconds"
                ),
            })
        return authorizers

    def _get_rest_api_resources(self, client, api_id: str) -> list[dict]:
        api_resources = []
        paginator = client.get_paginator("get_resources")
        for page in paginator.paginate(restApiId=api_id):
            for resource in page.get("items", []):
                methods = {}
                for method_name, method_info in resource.get(
                    "resourceMethods", {}
                ).items():
                    # Get full method details
                    try:
                        method_resp = client.get_method(
                            restApiId=api_id,
                            resourceId=resource["id"],
                            httpMethod=method_name,
                        )
                        methods[method_name] = {
                            "http_method": method_resp.get("httpMethod", ""),
                            "authorization_type": method_resp.get(
                                "authorizationType", ""
                            ),
                            "authorizer_id": method_resp.get(
                                "authorizerId", ""
                            ),
                            "api_key_required": method_resp.get(
                                "apiKeyRequired", False
                            ),
                            "request_parameters": method_resp.get(
                                "requestParameters", {}
                            ),
                            "request_models": method_resp.get(
                                "requestModels", {}
                            ),
                            "method_integration": method_resp.get(
                                "methodIntegration", {}
                            ),
                        }
                    except ClientError:
                        methods[method_name] = {"http_method": method_name}

                api_resources.append({
                    "id": resource.get("id", ""),
                    "parent_id": resource.get("parentId", ""),
                    "path_part": resource.get("pathPart", ""),
                    "path": resource.get("path", ""),
                    "methods": methods,
                })
        return api_resources

    # -------------------------------------------------------------------------
    # HTTP APIs (API Gateway v2)
    # -------------------------------------------------------------------------

    def _collect_http_apis(self, region: str) -> list[Resource]:
        resources: list[Resource] = []
        client = self._get_client("apigatewayv2", region)

        try:
            apis_resp = client.get_apis()
        except ClientError as exc:
            self.logger.warning(
                "failed_to_list_http_apis",
                region=region,
                error=str(exc),
            )
            return resources

        for api in apis_resp.get("Items", []):
            api_id = api["ApiId"]
            api_name = api.get("Name", "")

            configuration: dict = {
                "id": api_id,
                "name": api_name,
                "api_endpoint": api.get("ApiEndpoint", ""),
                "api_gateway_managed": api.get("ApiGatewayManaged", False),
                "api_key_selection_expression": api.get(
                    "ApiKeySelectionExpression", ""
                ),
                "cors_configuration": api.get("CorsConfiguration", {}),
                "created_date": (
                    api["CreatedDate"].isoformat()
                    if api.get("CreatedDate")
                    else None
                ),
                "description": api.get("Description", ""),
                "disable_schema_validation": api.get(
                    "DisableSchemaValidation", False
                ),
                "disable_execute_api_endpoint": api.get(
                    "DisableExecuteApiEndpoint", False
                ),
                "import_info": api.get("ImportInfo", []),
                "protocol_type": api.get("ProtocolType", ""),
                "route_selection_expression": api.get(
                    "RouteSelectionExpression", ""
                ),
                "version": api.get("Version", ""),
                "warnings": api.get("Warnings", []),
            }

            # Get stages
            try:
                configuration["stages"] = self._get_http_api_stages(
                    client, api_id
                )
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_get_http_api_stages",
                    api=api_name,
                    error=str(exc),
                )
                configuration["stages"] = []

            # Get authorizers
            try:
                configuration["authorizers"] = self._get_http_api_authorizers(
                    client, api_id
                )
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_get_http_api_authorizers",
                    api=api_name,
                    error=str(exc),
                )
                configuration["authorizers"] = []

            # Get routes
            try:
                configuration["routes"] = self._get_http_api_routes(
                    client, api_id
                )
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_get_http_api_routes",
                    api=api_name,
                    error=str(exc),
                )
                configuration["routes"] = []

            # Tags
            tags = api.get("Tags", {})

            resources.append(
                self._build_resource(
                    region=region,
                    resource_type="http_api",
                    resource_id=api_id,
                    resource_name=api_name,
                    configuration=configuration,
                    tags=tags,
                )
            )

        return resources

    def _get_http_api_stages(self, client, api_id: str) -> list[dict]:
        stages = []
        resp = client.get_stages(ApiId=api_id)
        for stage in resp.get("Items", []):
            stages.append({
                "stage_name": stage.get("StageName", ""),
                "auto_deploy": stage.get("AutoDeploy", False),
                "deployment_id": stage.get("DeploymentId", ""),
                "description": stage.get("Description", ""),
                "default_route_settings": stage.get(
                    "DefaultRouteSettings", {}
                ),
                "route_settings": stage.get("RouteSettings", {}),
                "stage_variables": stage.get("StageVariables", {}),
                "access_log_settings": stage.get("AccessLogSettings", {}),
                "api_gateway_managed": stage.get("ApiGatewayManaged", False),
                "created_date": (
                    stage["CreatedDate"].isoformat()
                    if stage.get("CreatedDate")
                    else None
                ),
                "last_updated_date": (
                    stage["LastUpdatedDate"].isoformat()
                    if stage.get("LastUpdatedDate")
                    else None
                ),
                "tags": stage.get("Tags", {}),
            })
        return stages

    def _get_http_api_authorizers(self, client, api_id: str) -> list[dict]:
        authorizers = []
        resp = client.get_authorizers(ApiId=api_id)
        for auth in resp.get("Items", []):
            authorizers.append({
                "authorizer_id": auth.get("AuthorizerId", ""),
                "name": auth.get("Name", ""),
                "authorizer_type": auth.get("AuthorizerType", ""),
                "authorizer_uri": auth.get("AuthorizerUri", ""),
                "identity_source": auth.get("IdentitySource", ""),
                "identity_validation_expression": auth.get(
                    "IdentityValidationExpression", ""
                ),
                "jwt_configuration": auth.get("JwtConfiguration", {}),
                "authorizer_credentials_arn": auth.get(
                    "AuthorizerCredentialsArn", ""
                ),
                "authorizer_payload_format_version": auth.get(
                    "AuthorizerPayloadFormatVersion", ""
                ),
                "authorizer_result_ttl_in_seconds": auth.get(
                    "AuthorizerResultTtlInSeconds"
                ),
                "enable_simple_responses": auth.get(
                    "EnableSimpleResponses", False
                ),
            })
        return authorizers

    def _get_http_api_routes(self, client, api_id: str) -> list[dict]:
        routes = []
        resp = client.get_routes(ApiId=api_id)
        for route in resp.get("Items", []):
            routes.append({
                "route_id": route.get("RouteId", ""),
                "route_key": route.get("RouteKey", ""),
                "api_gateway_managed": route.get("ApiGatewayManaged", False),
                "api_key_required": route.get("ApiKeyRequired", False),
                "authorization_scopes": route.get("AuthorizationScopes", []),
                "authorization_type": route.get("AuthorizationType", ""),
                "authorizer_id": route.get("AuthorizerId", ""),
                "model_selection_expression": route.get(
                    "ModelSelectionExpression", ""
                ),
                "operation_name": route.get("OperationName", ""),
                "request_models": route.get("RequestModels", {}),
                "request_parameters": route.get("RequestParameters", {}),
                "route_response_selection_expression": route.get(
                    "RouteResponseSelectionExpression", ""
                ),
                "target": route.get("Target", ""),
            })
        return routes
