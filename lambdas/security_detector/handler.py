"""AWS Security Misconfiguration Detector Lambda (CloudTrail -> EventBridge -> Lambda -> Bedrock -> SNS).

Inspects EC2 Security Group ingress changes (`AuthorizeSecurityGroupIngress` and
`ModifySecurityGroupRules`) for risky public exposure (0.0.0.0/0 or ::/0 on sensitive ports
such as SSH 22, RDP 3389, MySQL 3306, Postgres 5432, or all-ports). Ignores failed API calls
(`errorCode`), validates identifiers before interpolating them into prompts or CLI commands,
uses bounded Bedrock timeouts with deterministic fallback so security alerts are never dropped,
and publishes a human-in-the-loop rollback CLI command to SNS without auto-mutating firewalls.
"""

from __future__ import annotations

import os
import re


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

SG_ID_RE = re.compile(r"^sg-[0-9a-f]{8,17}$")
REGION_RE = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d+$")
PROTO_RE = re.compile(r"^(?:-1|tcp|udp|icmp|6|17)$")


def _boto3_client(service: str, region_name: str, *, connect_timeout: int = 3, read_timeout: int = 8):
    import boto3  # Provided by AWS Lambda python3.12 runtime
    from botocore.config import Config

    cfg = Config(
        connect_timeout=connect_timeout,
        read_timeout=read_timeout,
        retries={"max_attempts": 1},
    )
    return boto3.client(service, region_name=region_name, config=cfg)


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


def _safe_group_id(raw: object) -> str:
    text = str(raw or "").strip()
    return text if SG_ID_RE.match(text) else "invalid-sg-id"


def _safe_region(raw: object) -> str:
    text = str(raw or "").strip()
    return text if REGION_RE.match(text) else "us-east-1"


def _safe_protocol(raw: object) -> str:
    text = str(raw or "tcp").strip().lower()
    return text if PROTO_RE.match(text) else "tcp"


def _normalize_permissions(event_name: str, req: dict) -> list[dict]:
    """Normalize AuthorizeSecurityGroupIngress and ModifySecurityGroupRules shapes."""
    if event_name == "ModifySecurityGroupRules":
        mod = req.get("ModifySecurityGroupRulesRequest") or req
        rules = mod.get("SecurityGroupRule") or []
        if isinstance(rules, dict):
            rules = [rules]
        normalized = []
        for entry in rules:
            rule = entry.get("SecurityGroupRule") or entry
            perm = {
                "ipProtocol": rule.get("IpProtocol", "tcp"),
                "fromPort": rule.get("FromPort"),
                "toPort": rule.get("ToPort"),
                "ipRanges": {"items": [{"cidrIp": rule["CidrIpv4"]}]} if rule.get("CidrIpv4") else {"items": []},
                "ipv6Ranges": {"items": [{"cidrIpv6": rule["CidrIpv6"]}]} if rule.get("CidrIpv6") else {"items": []},
            }
            normalized.append(perm)
        return normalized

    ip_permissions = (req.get("ipPermissions") or {}).get("items") or []
    if not ip_permissions and req.get("cidrIp"):
        ip_permissions = [
            {
                "ipProtocol": req.get("ipProtocol", "tcp"),
                "fromPort": req.get("fromPort"),
                "toPort": req.get("toPort"),
                "ipRanges": {"items": [{"cidrIp": req.get("cidrIp")}]},
            }
        ]
    return ip_permissions


def extract_public_findings(event: dict) -> dict | None:
    """Parse an EventBridge CloudTrail EC2 Security Group event and return risky public exposures."""
    detail = event.get("detail") or {}
    # Ignore failed/denied CloudTrail API calls so unauthorized attempts don't produce false alarms.
    if detail.get("errorCode") or detail.get("errorMessage"):
        return None

    event_name = detail.get("eventName", "")
    if event_name not in ("AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules"):
        return None

    req = detail.get("requestParameters") or {}
    mod_req = req.get("ModifySecurityGroupRulesRequest") or {}
    raw_sg = req.get("groupId") or req.get("GroupId") or mod_req.get("GroupId")
    group_id = _safe_group_id(raw_sg)
    region = _safe_region(detail.get("awsRegion") or event.get("region") or os.environ.get("AWS_REGION", "us-east-1"))
    actor = str((detail.get("userIdentity") or {}).get("arn", "unknown-principal"))
    event_time = str(detail.get("eventTime") or event.get("time") or "")

    ip_permissions = _normalize_permissions(event_name, req)
    exposures: list[dict] = []
    seen_rules: set[tuple] = set()

    for perm in ip_permissions:
        proto = _safe_protocol(perm.get("ipProtocol", "tcp"))
        from_port = int(perm["fromPort"]) if perm.get("fromPort") is not None else None
        to_port = int(perm["toPort"]) if perm.get("toPort") is not None else None
        matched_ports = _port_matches(from_port, to_port, proto)
        if not matched_ports:
            continue

        ipv4_items = (perm.get("ipRanges") or {}).get("items") or []
        ipv6_items = (perm.get("ipv6Ranges") or {}).get("items") or []

        for item in ipv4_items:
            cidr = item.get("cidrIp", "")
            if cidr == PUBLIC_IPV4:
                key = (proto, from_port, to_port, cidr, "ipv4")
                if key not in seen_rules:
                    seen_rules.add(key)
                    exposures.append(
                        {
                            "protocol": proto,
                            "from_port": from_port,
                            "to_port": to_port,
                            "port": matched_ports[0][0],
                            "services": [svc for _, svc in matched_ports],
                            "service": ", ".join(svc for _, svc in matched_ports),
                            "cidr": cidr,
                            "ip_version": "ipv4",
                        }
                    )

        for item in ipv6_items:
            cidr6 = item.get("cidrIpv6", "")
            if cidr6 == PUBLIC_IPV6:
                key = (proto, from_port, to_port, cidr6, "ipv6")
                if key not in seen_rules:
                    seen_rules.add(key)
                    exposures.append(
                        {
                            "protocol": proto,
                            "from_port": from_port,
                            "to_port": to_port,
                            "port": matched_ports[0][0],
                            "services": [svc for _, svc in matched_ports],
                            "service": ", ".join(svc for _, svc in matched_ports),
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
                f"--ip-permissions 'IpProtocol={exp['protocol']},FromPort={exp['from_port']},ToPort={exp['to_port']},Ipv6Ranges=[{{CidrIpv6={exp['cidr']}}}]' "
                f"--region {region}"
            )
        elif exp["from_port"] != exp["to_port"]:
            rollback_commands.append(
                f"aws ec2 revoke-security-group-ingress --group-id {group_id} "
                f"--ip-permissions 'IpProtocol={exp['protocol']},FromPort={exp['from_port']},ToPort={exp['to_port']},IpRanges=[{{CidrIp={exp['cidr']}}}]' "
                f"--region {region}"
            )
        else:
            rollback_commands.append(
                f"aws ec2 revoke-security-group-ingress --group-id {group_id} "
                f"--protocol {exp['protocol']} --port {exp['from_port']} --cidr {exp['cidr']} --region {region}"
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
    ports_desc = ", ".join(
        f"{e['service']} (ports {e['from_port']}-{e['to_port']} -> {e['cidr']})"
        if e["from_port"] != e["to_port"]
        else f"{e['service']} (port {e['port']} -> {e['cidr']})"
        for e in finding["exposures"]
    )
    prompt = (
        "You are a cloud security engineer writing a concise 3-sentence incident alert for a human operator. "
        f"In AWS region {finding['region']}, Security Group {finding['group_id']} just opened public ingress: "
        f"{ports_desc}. Explain the immediate security risk in plain English and remind the operator to review "
        "and run the provided AWS CLI rollback command."
    )
    try:
        client = bedrock_client or _boto3_client(
            "bedrock-runtime", finding["region"], connect_timeout=3, read_timeout=8
        )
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
    port_label = (
        f"ports {first['from_port']}-{first['to_port']}"
        if first["from_port"] != first["to_port"]
        else f"port {first['port']}"
    )
    subject = f"[CRITICAL][AWS Guardrail] {first['service']} ({port_label}) open to {first['cidr']} on {finding['group_id']}"
    subject = subject[:100]

    exposure_lines = [
        f"  - {e['service']} | protocol={e['protocol']} | ports={e['from_port']}..{e['to_port']} | cidr={e['cidr']}"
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
    sns = sns_client or _boto3_client("sns", finding["region"], connect_timeout=3, read_timeout=8)
    resp = sns.publish(TopicArn=topic_arn, Subject=subject, Message=message)
    return {
        "alert_sent": True,
        "message_id": resp.get("MessageId"),
        "group_id": finding["group_id"],
        "exposure_count": len(finding["exposures"]),
        "summary_source": source,
        "rollback_commands": finding["rollback_commands"],
    }
