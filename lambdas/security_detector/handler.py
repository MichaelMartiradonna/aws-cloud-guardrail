"""AWS Security Misconfiguration Detector Lambda (CloudTrail -> EventBridge -> Lambda -> Bedrock -> SNS).

Inspects EC2 Security Group ingress changes for risky public exposure (0.0.0.0/0 or ::/0 on
sensitive ports such as SSH 22, RDP 3389, MySQL 3306, Postgres 5432, or all-ports).
Generates a plain-English risk summary via Amazon Bedrock (with deterministic fallback if
Bedrock is unavailable) and publishes a human-in-the-loop rollback CLI command to SNS.
Never auto-mutates infrastructure without human approval.
"""

from __future__ import annotations

import json
import os


def _boto3_client(service: str, region_name: str):
    import boto3  # Provided by AWS Lambda python3.12 runtime

    return boto3.client(service, region_name=region_name)


SENSITIVE_PORTS = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    27017: "MongoDB",
    6379: "Redis",
}
PUBLIC_IPV4 = "0.0.0.0/0"
PUBLIC_IPV6 = "::/0"


def _port_matches(from_port: int | None, to_port: int | None, ip_protocol: str) -> list[tuple[int, str]]:
    if str(ip_protocol) == "-1":
        return [(-1, "ALL TRAFFIC")]
    if from_port is None or to_port is None:
        return []
    matched = []
    for port, label in SENSITIVE_PORTS.items():
        if from_port <= port <= to_port:
            matched.append((port, label))
    return matched


def extract_public_findings(event: dict) -> dict | None:
    """Parse an EventBridge CloudTrail EC2 Security Group event and return risky public exposures."""
    detail = event.get("detail") or {}
    event_name = detail.get("eventName", "")
    if event_name not in ("AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules"):
        return None

    req = detail.get("requestParameters") or {}
    group_id = req.get("groupId") or req.get("GroupId") or "unknown-sg"
    region = detail.get("awsRegion") or event.get("region") or os.environ.get("AWS_REGION", "us-east-1")
    actor = (detail.get("userIdentity") or {}).get("arn", "unknown-principal")
    event_time = detail.get("eventTime") or event.get("time") or ""

    ip_permissions = (req.get("ipPermissions") or {}).get("items") or []
    # Also handle single-rule shorthand parameters if present
    if not ip_permissions and req.get("cidrIp"):
        ip_permissions = [
            {
                "ipProtocol": req.get("ipProtocol", "tcp"),
                "fromPort": req.get("fromPort"),
                "toPort": req.get("toPort"),
                "ipRanges": {"items": [{"cidrIp": req.get("cidrIp")}]},
            }
        ]

    exposures: list[dict] = []
    for perm in ip_permissions:
        proto = str(perm.get("ipProtocol", "tcp"))
        from_port = perm.get("fromPort")
        to_port = perm.get("toPort")
        matched_ports = _port_matches(
            int(from_port) if from_port is not None else None,
            int(to_port) if to_port is not None else None,
            proto,
        )
        if not matched_ports:
            continue

        ipv4_items = (perm.get("ipRanges") or {}).get("items") or []
        ipv6_items = (perm.get("ipv6Ranges") or {}).get("items") or []

        for item in ipv4_items:
            cidr = item.get("cidrIp", "")
            if cidr == PUBLIC_IPV4:
                for port, service in matched_ports:
                    exposures.append(
                        {
                            "protocol": proto,
                            "port": port,
                            "service": service,
                            "cidr": cidr,
                            "ip_version": "ipv4",
                        }
                    )

        for item in ipv6_items:
            cidr6 = item.get("cidrIpv6", "")
            if cidr6 == PUBLIC_IPV6:
                for port, service in matched_ports:
                    exposures.append(
                        {
                            "protocol": proto,
                            "port": port,
                            "service": service,
                            "cidr": cidr6,
                            "ip_version": "ipv6",
                        }
                    )

    if not exposures:
        return None

    rollback_commands = []
    for exp in exposures:
        if exp["protocol"] == "-1":
            rollback_commands.append(
                f"aws ec2 revoke-security-group-ingress --group-id {group_id} --protocol -1 --cidr {exp['cidr']} --region {region}"
            )
        elif exp["ip_version"] == "ipv6":
            rollback_commands.append(
                f"aws ec2 revoke-security-group-ingress --group-id {group_id} "
                f"--ip-permissions 'IpProtocol={exp['protocol']},FromPort={exp['port']},ToPort={exp['port']},Ipv6Ranges=[{{CidrIpv6={exp['cidr']}}}]' "
                f"--region {region}"
            )
        else:
            rollback_commands.append(
                f"aws ec2 revoke-security-group-ingress --group-id {group_id} "
                f"--protocol {exp['protocol']} --port {exp['port']} --cidr {exp['cidr']} --region {region}"
            )

    return {
        "event_name": event_name,
        "event_time": event_time,
        "region": region,
        "actor": actor,
        "group_id": group_id,
        "exposures": exposures,
        "rollback_commands": rollback_commands,
    }


def summarize_with_bedrock(finding: dict, bedrock_client=None) -> tuple[str, str]:
    """Return (plain_english_summary, summary_source) via Amazon Bedrock Converse API with fallback."""
    model_id = os.environ.get("BEDROCK_MODEL_ID", "us.amazon.nova-micro-v1:0")
    ports_desc = ", ".join(f"{e['service']} (port {e['port']} -> {e['cidr']})" for e in finding["exposures"])
    prompt = (
        "You are a cloud security engineer writing a concise 3-sentence incident alert for a human operator. "
        f"In AWS region {finding['region']}, Security Group {finding['group_id']} just opened public ingress: "
        f"{ports_desc}. Explain the immediate security risk in plain English and remind the operator to review "
        "and run the provided AWS CLI rollback command."
    )
    try:
        client = bedrock_client or _boto3_client("bedrock-runtime", finding["region"])
        resp = client.converse(
            modelId=model_id,
            messages=[{"role": "user", "content": [{"text": prompt}]}],
            inferenceConfig={"maxTokens": 180, "temperature": 0.1},
        )
        blocks = resp.get("output", {}).get("message", {}).get("content", [])
        text = " ".join(b.get("text", "").strip() for b in blocks if b.get("text")).strip()
        if text:
            return text, f"bedrock:{model_id}"
    except Exception as err:  # Graceful fallback so security alerts are never dropped
        fallback_note = f"fallback (Bedrock unavailable: {type(err).__name__})"
        return (
            f"Public internet access ({ports_desc}) was added to Security Group {finding['group_id']} in "
            f"{finding['region']}. Exposing administrative or database ports to the public internet invites "
            "automated brute-force and credential-stuffing attacks. Review whether this rule is authorized "
            "and run the human-in-the-loop rollback command below immediately if unintended.",
            fallback_note,
        )

    return (
        f"Public exposure detected ({ports_desc}) on {finding['group_id']}. Review and revoke immediately if unintended.",
        "fallback:empty_response",
    )


def format_sns_alert(finding: dict, summary: str, summary_source: str) -> tuple[str, str]:
    first = finding["exposures"][0]
    subject = f"[CRITICAL][AWS Guardrail] {first['service']} (port {first['port']}) open to {first['cidr']} on {finding['group_id']}"
    # SNS subjects are capped at 100 ASCII characters
    subject = subject[:100]

    exposure_lines = [
        f"  - {e['service']} | protocol={e['protocol']} | port={e['port']} | cidr={e['cidr']}"
        for e in finding["exposures"]
    ]
    rollback_lines = [f"  {cmd}" for cmd in finding["rollback_commands"]]

    body = "\n".join(
        [
            "AWS SECURITY MISCONFIGURATION ALERT (Human-in-the-Loop)",
            "======================================================",
            f"Event:          {finding['event_name']}",
            f"Time (UTC):     {finding['event_time']}",
            f"Region:         {finding['region']}",
            f"Security Group: {finding['group_id']}",
            f"Principal:      {finding['actor']}",
            "",
            "Exposed Rules Detected:",
            *exposure_lines,
            "",
            f"Risk Summary ({summary_source}):",
            summary,
            "",
            "Human-in-the-Loop Rollback Command(s) (NOT auto-executed):",
            *rollback_lines,
            "",
            "No automated firewall mutation was performed. Verify authorization before revoking.",
        ]
    )
    return subject, body


def lambda_handler(event: dict, _context=None, *, sns_client=None, bedrock_client=None) -> dict:
    finding = extract_public_findings(event)
    if finding is None:
        return {"alert_sent": False, "reason": "No sensitive public ingress exposure detected."}

    summary, source = summarize_with_bedrock(finding, bedrock_client=bedrock_client)
    subject, message = format_sns_alert(finding, summary, source)

    topic_arn = os.environ["SNS_TOPIC_ARN"]
    sns = sns_client or _boto3_client("sns", finding["region"])
    resp = sns.publish(TopicArn=topic_arn, Subject=subject, Message=message)
    return {
        "alert_sent": True,
        "message_id": resp.get("MessageId"),
        "group_id": finding["group_id"],
        "exposure_count": len(finding["exposures"]),
        "summary_source": source,
        "rollback_commands": finding["rollback_commands"],
    }
