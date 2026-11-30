# AWS Cloud Guardrail — Security Misconfiguration Detector & Zombie FinOps Scanner (Terraform)

A least-privilege, ephemeral-friendly AWS security & FinOps guardrail provisioned entirely in **Terraform**:

1. **Real-Time Security Misconfiguration Detector (`<30s`):** `CloudTrail → EventBridge → Lambda → Amazon Bedrock → SNS` catches public ingress (`0.0.0.0/0` or `::/0`) on sensitive ports (SSH `22`, RDP `3389`, DB ports, or all-traffic), summarizes the risk in plain English via Amazon Bedrock (with deterministic fallback so security alerts are never dropped), and emails a **human-in-the-loop AWS CLI rollback command** without auto-mutating infrastructure.
2. **Scheduled Read-Only Zombie FinOps Scanner:** `EventBridge (daily) → Lambda → EC2 / Cost Explorer → SNS` identifies unattached EBS volumes (`available`), idle Elastic IPs, and 7-day unblended Cost Explorer spend, emitting read-only cleanup CLI recommendations.

## Part 1 — Architecture Diagram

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

## Part 2 — Terraform & Unit Tests

- Infrastructure as Code: [terraform/main.tf](terraform/main.tf), [terraform/variables.tf](terraform/variables.tf), [terraform/outputs.tf](terraform/outputs.tf), [terraform/versions.tf](terraform/versions.tf)
- Lambda handlers: [lambdas/security_detector/handler.py](lambdas/security_detector/handler.py), [lambdas/finops_scanner/handler.py](lambdas/finops_scanner/handler.py)
- Offline unit test suite (`5` tests, zero AWS credentials required):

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
