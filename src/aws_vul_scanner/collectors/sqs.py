"""AWS SQS resource collector."""

from __future__ import annotations

from botocore.exceptions import ClientError

from aws_vul_scanner.collectors import register_collector
from aws_vul_scanner.collectors.base import BaseCollector
from aws_vul_scanner.models import Resource


@register_collector
class SQSCollector(BaseCollector):
    service_name = "sqs"

    def collect(self) -> list[Resource]:
        resources: list[Resource] = []
        for region in self.regions:
            try:
                resources.extend(self._collect_queues(region))
            except ClientError as exc:
                self.logger.warning(
                    "failed_to_collect_sqs_queues",
                    region=region,
                    error=str(exc),
                )
        return resources

    def _collect_queues(self, region: str) -> list[Resource]:
        resources: list[Resource] = []
        client = self._get_client("sqs", region)

        paginator = client.get_paginator("list_queues")
        for page in paginator.paginate():
            for queue_url in page.get("QueueUrls", []):
                # Extract queue name from URL
                queue_name = queue_url.rsplit("/", 1)[-1]

                # Get all queue attributes
                try:
                    attrs_resp = client.get_queue_attributes(
                        QueueUrl=queue_url,
                        AttributeNames=["All"],
                    )
                    attributes = attrs_resp.get("Attributes", {})
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_get_queue_attributes",
                        queue=queue_name,
                        error=str(exc),
                    )
                    attributes = {}

                queue_arn = attributes.get("QueueArn", "")

                configuration = {
                    "arn": queue_arn,
                    "url": queue_url,
                    "name": queue_name,
                    "visibility_timeout": int(
                        attributes.get("VisibilityTimeout", 30)
                    ),
                    "maximum_message_size": int(
                        attributes.get("MaximumMessageSize", 262144)
                    ),
                    "message_retention_period": int(
                        attributes.get("MessageRetentionPeriod", 345600)
                    ),
                    "delay_seconds": int(attributes.get("DelaySeconds", 0)),
                    "receive_message_wait_time_seconds": int(
                        attributes.get("ReceiveMessageWaitTimeSeconds", 0)
                    ),
                    "policy": attributes.get("Policy", ""),
                    "redrive_policy": attributes.get("RedrivePolicy", ""),
                    "redrive_allow_policy": attributes.get(
                        "RedriveAllowPolicy", ""
                    ),
                    "dead_letter_target_arn": attributes.get(
                        "DeadLetterTargetArn", ""
                    ),
                    "fifo_queue": attributes.get("FifoQueue", "false") == "true",
                    "content_based_deduplication": (
                        attributes.get("ContentBasedDeduplication", "false") == "true"
                    ),
                    "deduplication_scope": attributes.get(
                        "DeduplicationScope", ""
                    ),
                    "fifo_throughput_limit": attributes.get(
                        "FifoThroughputLimit", ""
                    ),
                    "kms_master_key_id": attributes.get("KmsMasterKeyId", ""),
                    "kms_data_key_reuse_period_seconds": int(
                        attributes.get("KmsDataKeyReusePeriodSeconds", 300)
                    ),
                    "sqs_managed_sse_enabled": (
                        attributes.get("SqsManagedSseEnabled", "false") == "true"
                    ),
                    "approximate_number_of_messages": int(
                        attributes.get("ApproximateNumberOfMessages", 0)
                    ),
                    "approximate_number_of_messages_not_visible": int(
                        attributes.get("ApproximateNumberOfMessagesNotVisible", 0)
                    ),
                    "approximate_number_of_messages_delayed": int(
                        attributes.get("ApproximateNumberOfMessagesDelayed", 0)
                    ),
                    "created_timestamp": attributes.get("CreatedTimestamp", ""),
                    "last_modified_timestamp": attributes.get(
                        "LastModifiedTimestamp", ""
                    ),
                }

                # Get tags
                tags: dict[str, str] = {}
                try:
                    tag_resp = client.list_queue_tags(QueueUrl=queue_url)
                    tags = tag_resp.get("Tags", {})
                except ClientError as exc:
                    self.logger.warning(
                        "failed_to_get_queue_tags",
                        queue=queue_name,
                        error=str(exc),
                    )

                resources.append(
                    self._build_resource(
                        region=region,
                        resource_type="queue",
                        resource_id=queue_arn or queue_url,
                        resource_name=queue_name,
                        configuration=configuration,
                        tags=tags,
                    )
                )

        return resources
