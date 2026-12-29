# CloudGuard report: aws

Offline snapshot only; this is not a compliance certification.

| Rule | Severity | Status | Evidence field |
| --- | --- | --- | --- |
| AWS-S3-01 | high | pass | `s3_public_access_block` |
| AWS-LOG-01 | medium | fail | `cloudtrail_enabled` |
| AWS-IAM-01 | high | unknown | `root_mfa_enabled` |

## Recommendations
- **AWS-LOG-01 (fail)**: Review organization or account audit trail configuration.
- **AWS-IAM-01 (unknown)**: Verify root MFA and avoid root credentials for daily work.

Summary: 1 pass, 1 fail, 1 unknown.
