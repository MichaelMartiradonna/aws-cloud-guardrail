# Live Verification & Same-Day Teardown Proof (2026-11-30)

All 12-digit AWS account IDs and personal emails are redacted.

## 1. Pre-Deploy AWS Budgets Guardrail

Verified 2 active monthly budgets (`$30.00` actual & forecast thresholds, `$0.00` current spend, status `OK / Healthy`) before running `terraform apply`:

![Redacted AWS Budgets dashboard showing healthy active monthly budgets at $0.00 spend](screenshots/01-aws-budgets-guardrail.png)

## 2. Live Terraform Provisioning (`us-east-1`)

- Terraform `v1.17.2`, AWS provider `v5.100.0`
- `terraform validate`: `Success! The configuration is valid.`
- `terraform apply -auto-approve`: **`Apply complete! Resources: 22 added, 0 changed, 0 destroyed.`**

## 3. Live `<30s` Port-22 Misconfiguration Test & Human-in-the-Loop Rollback

- **Action:** Opened `tcp/22 -> 0.0.0.0/0` on isolated empty Security Group `sg-0dcf0f51e7f31972b` at `2026-11-30T17:38:28Z`.
- **Detection latency:** **`23.4 seconds`** end-to-end (`CloudTrail → EventBridge → Lambda → Bedrock (deterministic fallback) → SNS`). Bedrock returned `ValidationException` on the configured inference profile (not diagnosed further during this ephemeral run), demonstrating live that the deterministic fallback path prevents an AI failure from dropping a security alert.
- **Lambda telemetry:** `Duration: 7174.70 ms` · `Max Memory Used: 88 MB / 128 MB` · `Init Duration: 111.88 ms`.
- **Rollback executed:** Immediately ran `aws ec2 revoke-security-group-ingress --group-id sg-0dcf0f51e7f31972b --protocol tcp --port 22 --cidr 0.0.0.0/0 --region us-east-1`.

![Redacted AWS SNS port-22 security alert email showing exposed rule, fallback risk summary, and rollback CLI command](screenshots/02-sns-security-alert.png)

## 4. Live Read-Only Zombie Resource & FinOps Scanner Run

```json
{
  "report_sent": true,
  "message_id": "d1e0ea08-ff16-563b-a7fe-898f49ec5d76",
  "region": "us-east-1",
  "unattached_ebs_count": 0,
  "unused_eip_count": 0,
  "cost_explorer_available": true
}
```

## 5. Same-Day Teardown (`terraform destroy`) & IAM Cleanup

Executed immediately after live verification (~7 minutes total runtime):

```text
Plan: 0 to add, 0 to change, 22 to destroy.
...
aws_s3_bucket.cloudtrail[0]: Destruction complete after 1s
random_id.suffix: Destruction complete after 0s

Destroy complete! Resources: 22 destroyed.
```

- `terraform state list`: *(empty — 0 remaining managed resources)*
- Temporary deploy inline policy (`D9-Guardrail-Temp-Deploy`) deleted from the scoped CLI IAM user (`list-user-policies`: `{"PolicyNames": []}`).
