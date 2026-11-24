"""ITAR / CMMC Level 2 S3 Telemetry & Policy Enforcement Lab (stdlib only)."""

ALLOWED_VPCE = "vpce-0123456789abcdef0"
MIN_RETENTION_DAYS = 1825
MUTATION_ACTIONS = {
    "s3:PutObjectLockConfiguration",
    "s3:PutObjectRetention",
    "s3:PutBucketVersioning",
    "s3:PutBucketPolicy",
    "s3:PutBucketPublicAccessBlock",
    "s3:PutEncryptionConfiguration",
}


def evaluate_s3_event(event: dict) -> dict:
    """Evaluate an S3 API telemetry event against ITAR/CMMC guardrails."""
    violations = []
    if not event.get("secure_transport", False):
        violations.append("DenyInsecureTransport")
    if event.get("principal_us_person") != "true":
        violations.append("DenyNonUSPersonABAC")
    if event.get("source_vpce") != ALLOWED_VPCE:
        violations.append("DenyNonVPCEndpoint")
    action = event.get("action", "")
    role = event.get("principal_arn", "")
    if action in MUTATION_ACTIONS and ":role/TerraformCI" not in role:
        violations.append("ForbidManualStateMutation")
    if event.get("retention_days", 0) < MIN_RETENTION_DAYS:
        violations.append("EnforceWORMRetention")
    return {"allowed": len(violations) == 0, "violations": violations}


def run_audit(events: list[dict]) -> dict:
    """Audit a batch of telemetry events and return compliance summary."""
    results = [{"id": e["id"], **evaluate_s3_event(e)} for e in events]
    blocked = sum(1 for r in results if not r["allowed"])
    return {"total": len(results), "allowed": len(results) - blocked, "blocked": blocked, "results": results}


if __name__ == "__main__":
    import json
    sample = [{"id": "evt-01", "action": "s3:PutObject", "secure_transport": True, "principal_us_person": "true", "source_vpce": ALLOWED_VPCE, "retention_days": 1825}]
    print(json.dumps(run_audit(sample), indent=2))
