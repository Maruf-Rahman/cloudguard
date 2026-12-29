#!/usr/bin/env python3
"""Assess an explicitly normalized, offline cloud configuration snapshot."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path

VERSION = "0.1.0"
MISSING = object()

# Every rule is intentionally limited to the supplied evidence, not provider-wide assurance.
RULES = {
    "aws": (
        ("AWS-S3-01", "high", "s3_public_access_block", True,
         "S3 public-access block enabled", "Review account-level and bucket-level public-access blocks."),
        ("AWS-LOG-01", "medium", "cloudtrail_enabled", True,
         "CloudTrail enabled", "Review organization or account audit trail configuration."),
        ("AWS-IAM-01", "high", "root_mfa_enabled", True,
         "Root MFA enabled", "Verify root MFA and avoid root credentials for daily work."),
    ),
    "azure": (
        ("AZ-STOR-01", "high", "storage_allow_blob_public_access", False,
         "Storage anonymous blob access disabled", "Review anonymous access on the storage account."),
        ("AZ-STOR-02", "medium", "storage_https_only", True,
         "Storage HTTPS-only enabled", "Require secure transfer on the storage account."),
        ("AZ-STOR-03", "medium", "storage_minimum_tls_version", ("1.2", "1.3"),
         "Storage minimum TLS is 1.2 or higher", "Review client compatibility and minimum TLS policy."),
    ),
    "cloudflare": (
        ("CF-TLS-01", "high", "ssl_mode", "strict",
         "Zone TLS mode is Full (strict)", "Validate the origin certificate and set Full (strict) where supported."),
        ("CF-TLS-02", "medium", "minimum_tls_version", ("1.2", "1.3"),
         "Zone minimum TLS is 1.2 or higher", "Review client compatibility and minimum TLS policy."),
        ("CF-WAF-01", "medium", "managed_waf_enabled", True,
         "Managed WAF ruleset enabled", "Review available managed WAF rulesets, coverage and exclusions."),
    ),
}

class InputError(ValueError):
    pass

def unique_keys(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise InputError(f"duplicate JSON key: {k}")
        obj[k] = v
    return obj

def load_snapshot(path: Path) -> dict:
    if path.stat().st_size > 1_000_000:
        raise InputError("snapshot exceeds the 1 MB input limit")
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)

def valid_scalar(value, expected):
    if isinstance(expected, bool):
        return type(value) is bool
    return isinstance(value, str)

def check_snapshot(snapshot: dict) -> dict:
    if not isinstance(snapshot, dict) or snapshot.get("schema_version") != 1 or type(snapshot.get("schema_version")) is not int:
        raise InputError("schema_version must be integer 1")
    if set(snapshot) - {"schema_version", "provider", "configuration"}:
        raise InputError("unsupported top-level snapshot field; use normalized evidence only")
    provider = snapshot.get("provider")
    if not isinstance(provider, str) or provider not in RULES:
        raise InputError("provider must be aws, azure, or cloudflare")
    config = snapshot.get("configuration")
    if not isinstance(config, dict):
        raise InputError("configuration must be an object")
    allowed = {rule[2] for rule in RULES[provider]}
    extras = set(config) - allowed
    if extras:
        raise InputError("unsupported configuration keys: " + ", ".join(sorted(extras)))
    findings = []
    for rid, severity, field, expected, title, recommendation in RULES[provider]:
        value = config.get(field, MISSING)
        if value is MISSING or value is None:
            status = "unknown"
        elif not valid_scalar(value, expected):
            raise InputError(f"{field} must have the documented value type or null")
        else:
            if field in ("storage_minimum_tls_version", "minimum_tls_version") and value not in ("1.0", "1.1", "1.2", "1.3"):
                raise InputError(f"{field} must use a normalized TLS version or null")
            if field == "ssl_mode" and value not in ("off", "flexible", "full", "strict", "origin_pull"):
                raise InputError("ssl_mode must use a documented normalized mode or null")
            status = "pass" if (value in expected if isinstance(expected, tuple) else value == expected) else "fail"
        findings.append({
            "id": rid, "severity": severity, "title": title, "field": field,
            "status": status, "observed": None if value is MISSING else value,
            "expected": list(expected) if isinstance(expected, tuple) else expected,
            "recommendation": recommendation,
        })
    return {"tool_version": VERSION, "provider": provider,
            "summary": {status: sum(item["status"] == status for item in findings)
                        for status in ("pass", "fail", "unknown")}, "findings": findings}

def markdown(report):
    out = [f"# CloudGuard report: {report['provider']}", "",
           "Offline snapshot only; this is not a compliance certification.", "",
           "| Rule | Severity | Status | Evidence field |",
           "| --- | --- | --- | --- |"]
    for f in report["findings"]:
        out.append(f"| {f['id']} | {f['severity']} | {f['status']} | `{f['field']}` |")
    out += ["", "## Recommendations"]
    out += [f"- **{f['id']} ({f['status']})**: {f['recommendation']}" for f in report["findings"] if f["status"] != "pass"]
    out += ["", f"Summary: {report['summary']['pass']} pass, {report['summary']['fail']} fail, {report['summary']['unknown']} unknown."]
    return "\n".join(out)

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--fail-on", choices=("never","fail","unknown"), default="never",
                        help="exit 1 for failed findings, or failed/unknown findings")
    args = parser.parse_args(argv)
    try:
        report = check_snapshot(load_snapshot(args.snapshot))
    except (OSError, ValueError) as exc:
        parser.exit(2, f"cloudguard: invalid input: {exc}\n")
    print(json.dumps(report, indent=2) if args.format == "json" else markdown(report))
    if args.fail_on == "fail" and report["summary"]["fail"]:
        return 1
    if args.fail_on == "unknown" and (report["summary"]["fail"] or report["summary"]["unknown"]):
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
