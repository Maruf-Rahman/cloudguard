# CloudGuard

**Offline cloud configuration review | v0.1.0**

CloudGuard evaluates small, explicitly normalized configuration snapshots from AWS, Azure and Cloudflare against a documented defensive baseline. It reports evidence-backed pass, fail and unknown results. It does not connect to cloud accounts, use credentials, modify settings, scan networks, certify compliance, or claim complete cloud coverage.

## Quick start

Python 3.10 or newer; no third-party dependencies.

```sh
python cloudguard.py examples/aws.json
python cloudguard.py examples/azure.json --format markdown
python cloudguard.py examples/cloudflare.json --fail-on unknown
python -m unittest discover -s tests -v
```

The examples represent fictional assets. Their expected summaries are respectively 1/1/1, 2/1/0, and 1/1/1 (pass/fail/unknown). The last command using `--fail-on unknown` returns 1 by design. A completed review returns 0 by default; invalid input returns 2. `--fail-on fail` gates failed controls; `--fail-on unknown` gates failed or unknown controls. JSON is machine-readable; Markdown is useful for reviewing with stakeholders.

## Snapshot format

Use the documented `schemas/snapshot.schema.json`. Export only the necessary configuration facts via your organization's approved read-only process, and normalize them manually. Omit or set uncertain evidence to `null`, not to a guessed boolean. Use a separate snapshot for each relevant scope. Avoid account IDs, tenant IDs, origins, domain names, keys and personal information. Unknown is not a pass. The CLI validates provider, version, known configuration keys and value types; schema files are provided for integration.

| Provider | Normalized field | Source meaning |
|---|---|---|
| AWS | `s3_public_access_block` | Whether all applicable public-access block flags are confirmed enabled for the reviewed scope |
| AWS | `cloudtrail_enabled` | Whether logging is confirmed enabled for the applicable trail |
| AWS | `root_mfa_enabled` | Whether MFA is confirmed enabled for the root identity |
| Azure | `storage_allow_blob_public_access` | Whether anonymous blob access is allowed on the reviewed storage account |
| Azure | `storage_https_only` | Whether secure transfer is required |
| Azure | `storage_minimum_tls_version` | Minimum configured TLS version as a string, e.g. "1.2" |
| Cloudflare | `ssl_mode` | Normalized zone SSL mode: "off", "flexible", "full", "strict" (Full strict), or "origin_pull" (Strict SSL-only origin pull) |
| Cloudflare | `minimum_tls_version` | Zone minimum TLS version as a string |
| Cloudflare | `managed_waf_enabled` | Evidence that the relevant managed WAF ruleset is enabled |

The baseline is intentionally conservative. Check actual architecture, policy exceptions, deployed resources, inherited settings, plan availability and coverage separately. Findings are starting points, not proof of an exploitable vulnerability or proof that a pass is secure.

## Scope and responsible use

Read-only evidence, authorized configurations, fictional fixtures only. No active API access or remediation. Do not upload credentials or sensitive customer evidence. See SECURITY.md.

## Roadmap

- More structured provider coverage with explicit evidence provenance.
- Optional local parsers for documented redacted exports.
- Versioned baseline and configurable exceptions, with review records.
- Integration into authorized, least-privilege cloud review workflows.

MIT license. No warranty; review changes in a controlled environment before using them in policy decisions.
