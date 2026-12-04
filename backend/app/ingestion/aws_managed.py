"""Built-in models of common AWS-managed policies referenced by ARN but absent from snapshots.

These are deliberately small approximations. Anything not listed here is reported as
*unresolved* rather than guessed.
"""

from app.snapshot import ManagedPolicy, PolicyVersion, Snapshot, parse_policy_document

AWS_MANAGED_DOCUMENTS: dict[str, dict] = {
    "arn:aws:iam::aws:policy/AdministratorAccess": {
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
    },
    "arn:aws:iam::aws:policy/IAMFullAccess": {
        "Statement": [{"Effect": "Allow", "Action": ["iam:*", "organizations:DescribeAccount"], "Resource": "*"}]
    },
    "arn:aws:iam::aws:policy/PowerUserAccess": {
        "Statement": [
            {"Effect": "Allow", "NotAction": ["iam:*", "organizations:*", "account:*"], "Resource": "*"},
            {
                "Effect": "Allow",
                "Action": ["iam:CreateServiceLinkedRole", "iam:DeleteServiceLinkedRole", "iam:ListRoles"],
                "Resource": "*",
            },
        ]
    },
    "arn:aws:iam::aws:policy/ReadOnlyAccess": {
        "Statement": [{"Effect": "Allow", "Action": ["*:Get*", "*:List*", "*:Describe*"], "Resource": "*"}]
    },
    "arn:aws:iam::aws:policy/AWSLambda_FullAccess": {
        "Statement": [{"Effect": "Allow", "Action": ["lambda:*", "logs:*", "cloudwatch:*"], "Resource": "*"}]
    },
}


def resolve_policy_references(snap: Snapshot) -> None:
    """Attach built-in AWS-managed policies and record any policy ARN that cannot be modeled."""
    referenced: set[str] = set()
    for p in snap.principals.values():
        referenced.update(p.attached_policy_arns)
        if p.permissions_boundary_arn:
            referenced.add(p.permissions_boundary_arn)
    for g in snap.groups.values():
        referenced.update(g.attached_policy_arns)

    for arn in sorted(referenced):
        if arn in snap.policies:
            continue
        if arn in AWS_MANAGED_DOCUMENTS:
            snap.policies[arn] = ManagedPolicy(
                arn=arn,
                name=arn.rsplit("/", 1)[-1],
                aws_managed=True,
                versions=[
                    PolicyVersion(
                        version_id="v1",
                        is_default=True,
                        document=parse_policy_document(AWS_MANAGED_DOCUMENTS[arn]),
                    )
                ],
            )
        else:
            note = f"Policy {arn} is referenced but not present in the snapshot; treated as granting nothing."
            if note not in snap.unresolved:
                snap.unresolved.append(note)
