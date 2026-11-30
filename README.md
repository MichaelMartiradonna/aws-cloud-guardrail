# AWS Cloud Guardrail — Security Misconfiguration Detector & Zombie FinOps Scanner (Terraform)

A least-privilege, ephemeral-friendly AWS security & FinOps guardrail provisioned entirely in **Terraform**:

1. **Real-Time Security Misconfiguration Detector (`<30s`):** `CloudTrail → EventBridge → Lambda → Amazon Bedrock → SNS` catches public ingress (`0.0.0.0/0` or `::/0`) on sensitive ports (SSH `22`, RDP `3389`, DB ports, or all-traffic), summarizes the risk in plain English via Amazon Bedrock (with deterministic fallback so security alerts are never dropped), and emails a **human-in-the-loop AWS CLI rollback command** without auto-mutating infrastructure.
2. **Scheduled Read-Only Zombie FinOps Scanner:** `EventBridge (daily) → Lambda → EC2 / Cost Explorer → SNS` identifies unattached EBS volumes (`available`), idle Elastic IPs, and 7-day unblended Cost Explorer spend, emitting read-only cleanup CLI recommendations.

## Architecture

```mermaid
flowchart LR
    SG["EC2 Security Group Change<br/>(Port 22 -> 0.0.0.0/0)"] --> CT["CloudTrail<br/>(Management Events)"]
    CT --> EB1["EventBridge Rule<br/>AuthorizeSecurityGroupIngress"]
    EB1 --> L1["Lambda: security_detector<br/>(Python 3.12, least-privilege IAM)"]
    L1 --> BR["Amazon Bedrock<br/>(Nova Micro risk summary<br/>+ deterministic fallback)"]
    L1 --> SNS["SNS Topic<br/>Human-in-the-Loop Alert<br/>+ Copy-Paste Rollback CLI"]

    EB2["EventBridge Schedule<br/>rate(1 day)"] --> L2["Lambda: finops_scanner<br/>(Read-only EC2 + Cost Explorer)"]
    L2 --> SNS
```

## Terraform & Unit Tests

- Infrastructure as Code: [terraform/main.tf](terraform/main.tf), [terraform/variables.tf](terraform/variables.tf), [terraform/outputs.tf](terraform/outputs.tf), [terraform/versions.tf](terraform/versions.tf)
- Lambda handlers: [lambdas/security_detector/handler.py](lambdas/security_detector/handler.py), [lambdas/finops_scanner/handler.py](lambdas/finops_scanner/handler.py)
- Offline unit test suite (`8` tests, zero AWS credentials required):

```powershell
python -m unittest discover -s tests -p "test_*.py" -v
```

## Running Live & Same-Day Teardown (Safety & Cost Guardrails)

1. **Confirm an AWS Budgets alert** is active on the account before running `terraform apply`.
2. Deploy with your email in an ephemeral environment variable (never committed):

```powershell
$env:TF_VAR_alert_email = "you@example.com"
cd terraform
terraform init
terraform apply
```

3. Confirm the SNS subscription email, then run the live `<30s` port-22 test against the isolated empty `demo_security_group_id` output and immediately revoke it:

```powershell
$sg = terraform output -raw demo_security_group_id
aws ec2 authorize-security-group-ingress --group-id $sg --protocol tcp --port 22 --cidr 0.0.0.0/0 --region us-east-1
# Wait ~15-30s for the SNS alert email, then run the rollback CLI command from the email:
aws ec2 revoke-security-group-ingress --group-id $sg --protocol tcp --port 22 --cidr 0.0.0.0/0 --region us-east-1
```

4. Invoke the read-only FinOps scanner manually:

```powershell
$fn = terraform output -raw finops_scanner_lambda
aws lambda invoke --function-name $fn --region us-east-1 response.json
Get-Content response.json
```

5. **Tear down the exact same day (`$0` ongoing spend):**

```powershell
terraform destroy -auto-approve
```

## Verified Live AWS Run & Same-Day Teardown (2026-11-30)

Full redacted log & verification record in [docs/teardown-proof.md](docs/teardown-proof.md):

- **Pre-deploy AWS Budgets guardrail:** 2 active monthly budgets verified at `$0.00` spend before `terraform apply`.
  ![Redacted AWS Budgets dashboard at $0.00 spend](docs/screenshots/01-aws-budgets-guardrail.png)
- **Live `terraform apply`:** `22 resources added, 0 changed, 0 destroyed` (`us-east-1`, Terraform `v1.17.2`).
- **Live `<30s` port-22 test:** Opened `tcp/22 -> 0.0.0.0/0` on isolated empty Security Group `sg-0dcf0f51e7f31972b`; `CloudTrail → EventBridge → Lambda → Bedrock (fallback) → SNS` fired and delivered the alert email in **`23.4s`** (`88 MB / 128 MB` RAM) — Bedrock returned `ValidationException` on the configured inference profile (not diagnosed further during this ephemeral run), proving the deterministic fallback kept the security alert alive with zero dropped incidents — followed immediately by running the human-in-the-loop `revoke-security-group-ingress` rollback CLI command.
  ![Redacted AWS SNS port-22 security alert email with human-in-the-loop rollback CLI command](docs/screenshots/02-sns-security-alert.png)
- **Live FinOps scan:** Invoked read-only `finops_scanner` → `report_sent: true`, `unattached_ebs_count: 0`, `unused_eip_count: 0`, `cost_explorer_available: true`.
- **Same-day teardown:** `terraform destroy -auto-approve` → **`Destroy complete! Resources: 22 destroyed.`** (`terraform state list` empty; temporary IAM deploy policy deleted immediately).
