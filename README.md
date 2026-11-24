[![Aerospace S3 Telemetry CI](https://github.com/rfeatherstone-remote-engineer/aerospace-s3-telemetry-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/rfeatherstone-remote-engineer/aerospace-s3-telemetry-lab/actions/workflows/ci.yml)

# Aerospace & Defense S3 Telemetry & Policy Enforcement Lab

Zero-dependency Python 3.12 (`stdlib`-only) compliance evaluator and chaos telemetry simulator validating **ITAR (22 CFR 120–130)**, **NIST SP 800-171**, and **CMMC Level 2** guardrails.

## Compliance Control Matrix

| Guardrail Rule | Regulatory Citation | Enforced Telemetry Check |
| :--- | :--- | :--- |
| **DenyInsecureTransport** | NIST 800-171 3.13.8 | Blocks any request where `secure_transport != True` |
| **DenyNonUSPersonABAC** | ITAR 22 CFR 120.50 | Blocks access unless `principal_us_person == "true"` |
| **DenyNonVPCEndpoint** | CMMC AC.L2-3.1.3 | Restricts S3 API calls to `vpce-0123456789abcdef0` |
| **ForbidManualStateMutation** | CMMC CM.L2-3.4.2 | Blocks manual ClickOps retention/policy mutations |

## Pipeline Architecture

```text
+--------------------+     +-----------------------+     +--------------------+

| Telemetry Events   | --> | Policy Gate Engine    | --> | Compliance Output  |
| - TLS / VPC Check  |     | - USPerson=true ABAC  |     | - ALLOW -> S3 WORM |
| - ClickOps Chaos   |     | - Anti-ClickOps Guard |     | - DENY  -> Audit   |
+--------------------+     +-----------------------+     +--------------------+
```

## Sample CLI Output
```json
{
  "total": 1,
  "allowed": 1,
  "blocked": 0,
  "results": [{ "id": "evt-01", "allowed": true, "violations": [] }]
}
```

## Quickstart & Chaos Fault Injection
```bash
# Run full unit & compliance gate test suite
python3 -m unittest discover -s tests -v

# Execute sample ITAR telemetry audit
python3 src/telemetry_lab.py
```

## CI Supply-Chain Provenance
Every push to `main` runs automated `unittest` validation and publishes immutable `SHA256SUMS` and `sbom.spdx.json` (`SPDX-2.3`) provenance artifacts via GitHub Actions.

## License
Released under the MIT License (`Copyright (c) 2026 rfeatherstone-remote-engineer`).
