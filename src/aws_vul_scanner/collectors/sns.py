"""AWS SNS resource collector."""

from __future__ import annotations

from botocore.exceptions import ClientError

from aws_vul_scanner.collectors import register_collector
from aws_vul_scanner.collectors.base import BaseCollector
from aws_vul_scanner.models import Resource


@register_collector
class SNSCollector(BaseCollector):
    service_name = "sns"

    def collect(self) -> list[Resource]:
        resources: list[Resource] = []
        for region in self.regions:
            try:
                resources.extend(self._collect_topics(region))
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_collect_sns_topics",
                    region=region,
                    error=str(exc),
                )
            try:
                resources.extend(self._collect_subscriptions(region))
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_collect_sns_subscriptions",
                    region=region,
                    error=str(exc),
                )
        return resources

    def _collect_topics(self, region: str) -> list[Resource]:
        resources: list[Resource] = []
        client = self._get_client("sns", region)

        paginator = client.get_paginator("list_topics")
        for page in paginator.paginate():
            for topic in page.get("Topics", []):
                topic_arn = topic["TopicArn"]
                # Extract topic name from ARN
                topic_name = topic_arn.rsplit(":", 1)[-1]

                # Get topic attributes
                try:
                    attrs_resp = client.get_topic_attributes(TopicArn=topic_arn)
                    attributes = attrs_resp.get("Attributes", {})
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_get_topic_attributes",
                        topic=topic_arn,
                        error=str(exc),
                    )
                    attributes = {}

                configuration = {
                    "arn": topic_arn,
                    "name": topic_name,
                    "display_name": attributes.get("DisplayName", ""),
                    "owner": attributes.get("Owner", ""),
                    "policy": attributes.get("Policy", ""),
                    "delivery_policy": attributes.get("DeliveryPolicy", ""),
                    "effective_delivery_policy": attributes.get(
                        "EffectiveDeliveryPolicy", ""
                    ),
                    "subscriptions_confirmed": int(
                        attributes.get("SubscriptionsConfirmed", 0)
                    ),
                    "subscriptions_pending": int(
                        attributes.get("SubscriptionsPending", 0)
                    ),
                    "subscriptions_deleted": int(
                        attributes.get("SubscriptionsDeleted", 0)
                    ),
                    "kms_master_key_id": attributes.get("KmsMasterKeyId", ""),
                    "fifo_topic": attributes.get("FifoTopic", "false") == "true",
                    "content_based_deduplication": (
                        attributes.get("ContentBasedDeduplication", "false") == "true"
                    ),
                    "http_success_feedback_role_arn": attributes.get(
                        "HTTPSuccessFeedbackRoleArn", ""
                    ),
                    "http_failure_feedback_role_arn": attributes.get(
                        "HTTPFailureFeedbackRoleArn", ""
                    ),
                    "lambda_success_feedback_role_arn": attributes.get(
                        "LambdaSuccessFeedbackRoleArn", ""
                    ),
                    "lambda_failure_feedback_role_arn": attributes.get(
                        "LambdaFailureFeedbackRoleArn", ""
                    ),
                    "sqs_success_feedback_role_arn": attributes.get(
                        "SQSSuccessFeedbackRoleArn", ""
                    ),
                    "sqs_failure_feedback_role_arn": attributes.get(
                        "SQSFailureFeedbackRoleArn", ""
                    ),
                    "application_success_feedback_role_arn": attributes.get(
                        "ApplicationSuccessFeedbackRoleArn", ""
                    ),
                    "application_failure_feedback_role_arn": attributes.get(
                        "ApplicationFailureFeedbackRoleArn", ""
                    ),
                    "firehose_success_feedback_role_arn": attributes.get(
                        "FirehoseSuccessFeedbackRoleArn", ""
                    ),
                    "firehose_failure_feedback_role_arn": attributes.get(
                        "FirehoseFailureFeedbackRoleArn", ""
                    ),
                    "tracing_config": attributes.get("TracingConfig", ""),
                    "signature_version": attributes.get("SignatureVersion", ""),
                }

                # Get tags
                tags: dict[str, str] = {}
                try:
                    tag_resp = client.list_tags_for_resource(ResourceArn=topic_arn)
                    tags = self._parse_tags(tag_resp.get("Tags", []))
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_get_topic_tags",
                        topic=topic_arn,
                        error=str(exc),
                    )

                resources.append(
                    self._build_resource(
                        region=region,
                        resource_type="topic",
                        resource_id=topic_arn,
                        resource_name=topic_name,
                        configuration=configuration,
                        tags=tags,
                    )
                )

        return resources

    def _collect_subscriptions(self, region: str) -> list[Resource]:
        resources: list[Resource] = []
        client = self._get_client("sns", region)

        paginator = client.get_paginator("list_subscriptions")
        for page in paginator.paginate():
            for sub in page.get("Subscriptions", []):
                sub_arn = sub.get("SubscriptionArn", "")

                # Skip pending confirmations (ARN is "PendingConfirmation")
                if sub_arn == "PendingConfirmation" or not sub_arn.startswith("arn:"):
                    continue

                # Get subscription attributes for full detail
                try:
                    attrs_resp = client.get_subscription_attributes(
                        SubscriptionArn=sub_arn
                    )
                    attributes = attrs_resp.get("Attributes", {})
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_get_subscription_attributes",
                        subscription=sub_arn,
                        error=str(exc),
                    )
                    attributes = {}

                configuration = {
                    "arn": sub_arn,
                    "topic_arn": sub.get("TopicArn", ""),
                    "protocol": sub.get("Protocol", ""),
                    "endpoint": sub.get("Endpoint", ""),
                    "owner": sub.get("Owner", ""),
                    "subscription_principal": attributes.get(
                        "SubscriptionPrincipal", ""
                    ),
                    "confirmation_was_authenticated": (
                        attributes.get("ConfirmationWasAuthenticated", "false")
                        == "true"
                    ),
                    "delivery_policy": attributes.get("DeliveryPolicy", ""),
                    "effective_delivery_policy": attributes.get(
                        "EffectiveDeliveryPolicy", ""
                    ),
                    "filter_policy": attributes.get("FilterPolicy", ""),
                    "filter_policy_scope": attributes.get(
                        "FilterPolicyScope", ""
                    ),
                    "pending_confirmation": (
                        attributes.get("PendingConfirmation", "false") == "true"
                    ),
                    "raw_message_delivery": (
                        attributes.get("RawMessageDelivery", "false") == "true"
                    ),
                    "redrive_policy": attributes.get("RedrivePolicy", ""),
                    "subscription_role_arn": attributes.get(
                        "SubscriptionRoleArn", ""
                    ),
                }

                resources.append(
                    self._build_resource(
                        region=region,
                        resource_type="subscription",
                        resource_id=sub_arn,
                        resource_name=sub.get("Endpoint", ""),
                        configuration=configuration,
                    )
                )

        return resources
