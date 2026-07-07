"""Curated effective statements for common AWS-managed policies.

The engine cannot fetch AWS-managed policy documents offline, and their ARNs
(``arn:aws:iam::aws:policy/...``) are stable identifiers.  We encode the
security-relevant subset of the most common managed policies so that a
principal whose privilege comes from ``AdministratorAccess`` or
``IAMFullAccess`` is still correctly resolved.

Each entry maps a managed-policy name (the ARN suffix after ``policy/``, which
may include a path like ``job-function/``) to a list of raw IAM statements.
Unknown managed policies are reported by the resolver so callers can lower
confidence rather than silently assuming no permissions.
"""

from __future__ import annotations

_ALLOW = "Allow"


def _allow(actions, resource="*"):
    return {"Effect": _ALLOW, "Action": actions, "Resource": resource}


# name (ARN suffix, case-sensitive) -> list[statement dict]
MANAGED_POLICY_STATEMENTS: dict[str, list[dict]] = {
    "AdministratorAccess": [_allow("*")],
    "IAMFullAccess": [_allow("iam:*")],
    "AdministratorAccess-Amplify": [_allow("*")],
    # PowerUser: everything except IAM/Organizations/Account management.
    "PowerUserAccess": [
        {
            "Effect": _ALLOW,
            "NotAction": ["iam:*", "organizations:*", "account:*"],
            "Resource": "*",
        }
    ],
    "AmazonS3FullAccess": [_allow(["s3:*", "s3-object-lambda:*"])],
    "AmazonS3ReadOnlyAccess": [_allow(["s3:Get*", "s3:List*", "s3:Describe*"])],
    "AmazonEC2FullAccess": [
        _allow(["ec2:*", "elasticloadbalancing:*", "autoscaling:*", "cloudwatch:*"]),
        _allow("iam:PassRole"),
    ],
    "AWSLambda_FullAccess": [
        _allow(["lambda:*", "s3:*", "logs:*", "iam:ListRoles"]),
        _allow("iam:PassRole"),
    ],
    "AWSLambdaFullAccess": [
        _allow(["lambda:*", "s3:*", "logs:*", "iam:ListRoles"]),
        _allow("iam:PassRole"),
    ],
    "AWSLambda_ReadOnlyAccess": [_allow(["lambda:Get*", "lambda:List*"])],
    "SecretsManagerReadWrite": [_allow("secretsmanager:*")],
    "AmazonDynamoDBFullAccess": [_allow(["dynamodb:*", "dax:*"])],
    "AmazonDynamoDBReadOnlyAccess": [
        _allow(["dynamodb:Get*", "dynamodb:BatchGet*", "dynamodb:Query", "dynamodb:Scan", "dynamodb:List*", "dynamodb:Describe*"])
    ],
    "AmazonRDSFullAccess": [_allow(["rds:*", "cloudwatch:*", "logs:*"]), _allow("iam:PassRole")],
    "AmazonRDSDataFullAccess": [_allow(["rds-data:*", "secretsmanager:GetSecretValue"])],
    "AWSKeyManagementServicePowerUser": [
        _allow(["kms:CreateAlias", "kms:CreateKey", "kms:Describe*", "kms:List*", "kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey*"])
    ],
    "AmazonSSMFullAccess": [_allow(["ssm:*", "ec2:describeInstances"]), _allow("iam:PassRole")],
    "AWSCloudFormationFullAccess": [_allow("cloudformation:*")],
    # ReadOnlyAccess is enormous; approximate with the universal read verbs.
    "ReadOnlyAccess": [
        _allow(["*:Get*", "*:List*", "*:Describe*", "*:BatchGet*", "*:View*", "*:Search*"])
    ],
    "ViewOnlyAccess": [_allow(["*:List*", "*:Get*", "*:Describe*"])],
    "job-function/Billing": [_allow(["aws-portal:*", "budgets:*", "cur:*", "ce:*"])],
    "AmazonEC2ContainerRegistryFullAccess": [_allow("ecr:*")],
    "AmazonECS_FullAccess": [_allow(["ecs:*", "ec2:*", "elasticloadbalancing:*"]), _allow("iam:PassRole")],
    "AWSGlueConsoleFullAccess": [_allow("glue:*"), _allow("iam:PassRole")],
    "AWSDataPipeline_FullAccess": [_allow("datapipeline:*"), _allow("iam:PassRole")],
}


def statements_for_managed_arn(policy_arn: str) -> list[dict] | None:
    """Return raw statements for a managed policy ARN, or None if unknown.

    Only AWS-managed policies (``::aws:policy/``) are resolved here; customer
    managed policies are resolved from collected ``policy`` resources instead.
    """
    marker = ":policy/"
    idx = policy_arn.find(marker)
    if idx == -1:
        return None
    name = policy_arn[idx + len(marker) :]
    return MANAGED_POLICY_STATEMENTS.get(name)
