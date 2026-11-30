"""Scheduled Read-Only AWS Zombie Resource & FinOps Scanner Lambda.

Scans for:
  1. Unattached EBS volumes (`status=available`) — estimates $0.08/GB-month gp3 baseline waste.
  2. Unassociated Elastic IPs (`AssociationId` missing) — estimates $3.60/month ($0.005/hr) idle IPv4 fee.
  3. Last 7-day unblended spend from AWS Cost Explorer (degrades gracefully if Cost Explorer is not enabled).

Strictly read-only: NEVER deletes or releases resources automatically. Publishes a concise
FinOps report with human-review cleanup CLI commands to SNS.
"""

from __future__ import annotations

import datetime as dt
import os


def _boto3_client(service: str, region_name: str):
    import boto3  # Provided by AWS Lambda python3.12 runtime

    return boto3.client(service, region_name=region_name)


EBS_MONTHLY_USD_PER_GB = 0.08
IDLE_EIP_MONTHLY_USD = 3.60


def scan_unattached_ebs(ec2_client) -> list[dict]:
    paginator = ec2_client.get_paginator("describe_volumes")
    zombies: list[dict] = []
    for page in paginator.paginate(Filters=[{"Name": "status", "Values": ["available"]}]):
        for vol in page.get("Volumes", []):
            size_gb = int(vol.get("Size", 0))
            zombies.append(
                {
                    "volume_id": vol["VolumeId"],
                    "size_gb": size_gb,
                    "volume_type": vol.get("VolumeType", "gp3"),
                    "az": vol.get("AvailabilityZone", ""),
                    "est_monthly_usd": round(size_gb * EBS_MONTHLY_USD_PER_GB, 2),
                }
            )
    return zombies


def scan_unused_eips(ec2_client) -> list[dict]:
    resp = ec2_client.describe_addresses()
    unused: list[dict] = []
    for addr in resp.get("Addresses", []):
        if not addr.get("AssociationId"):
            unused.append(
                {
                    "allocation_id": addr.get("AllocationId", "unknown"),
                    "public_ip": addr.get("PublicIp", "unknown"),
                    "est_monthly_usd": IDLE_EIP_MONTHLY_USD,
                }
            )
    return unused


def fetch_recent_cost(ce_client, today: dt.date | None = None) -> dict:
    end = today or dt.date.today()
    start = end - dt.timedelta(days=7)
    try:
        resp = ce_client.get_cost_and_usage(
            TimePeriod={"Start": start.isoformat(), "End": end.isoformat()},
            Granularity="DAILY",
            Metrics=["UnblendedCost"],
            GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}],
        )
        by_service: dict[str, float] = {}
        for day in resp.get("ResultsByTime", []):
            for group in day.get("Groups", []):
                svc = group["Keys"][0]
                amt = float(group["Metrics"]["UnblendedCost"]["Amount"])
                by_service[svc] = round(by_service.get(svc, 0.0) + amt, 4)
        total = round(sum(by_service.values()), 4)
        top = sorted(by_service.items(), key=lambda kv: kv[1], reverse=True)[:5]
        return {
            "available": True,
            "window": f"{start.isoformat()}..{end.isoformat()}",
            "total_usd": total,
            "top_services": [{"service": k, "usd": v} for k, v in top if v > 0],
        }
    except Exception as err:
        return {
            "available": False,
            "window": f"{start.isoformat()}..{end.isoformat()}",
            "note": f"Cost Explorer unavailable ({type(err).__name__}): {err}",
        }


def format_finops_report(region: str, ebs: list[dict], eips: list[dict], cost: dict) -> tuple[str, str]:
    monthly_waste = round(
        sum(v["est_monthly_usd"] for v in ebs) + sum(e["est_monthly_usd"] for e in eips),
        2,
    )
    zombie_total = len(ebs) + len(eips)
    subject = f"[AWS FinOps Scanner] {zombie_total} zombie resource(s) (~${monthly_waste:.2f}/mo) in {region}"[:100]

    lines = [
        "AWS READ-ONLY FINOPS & ZOMBIE RESOURCE REPORT",
        "=============================================",
        f"Region:                    {region}",
        f"Unattached EBS Volumes:    {len(ebs)}",
        f"Unused Elastic IPs:        {len(eips)}",
        f"Estimated Monthly Waste:   ${monthly_waste:.2f}/mo",
        "",
    ]

    if ebs:
        lines.append("Unattached EBS Volumes (review before deleting):")
        for v in ebs:
            lines.append(
                f"  - {v['volume_id']} ({v['size_gb']} GiB {v['volume_type']}, {v['az']}, ~${v['est_monthly_usd']:.2f}/mo)"
            )
            lines.append(f"    CLI: aws ec2 delete-volume --volume-id {v['volume_id']} --region {region}")
        lines.append("")

    if eips:
        lines.append("Unused Elastic IPs (review before releasing):")
        for e in eips:
            lines.append(f"  - {e['allocation_id']} ({e['public_ip']}, ~${e['est_monthly_usd']:.2f}/mo)")
            lines.append(f"    CLI: aws ec2 release-address --allocation-id {e['allocation_id']} --region {region}")
        lines.append("")

    if zombie_total == 0:
        lines.append("0 zombie EBS volumes or idle Elastic IPs found.")
        lines.append("")

    lines.append(f"Cost Explorer 7-Day Spend ({cost['window']}):")
    if cost["available"]:
        lines.append(f"  Total Unblended Spend: ${cost['total_usd']:.4f}")
        for svc in cost["top_services"]:
            lines.append(f"  - {svc['service']}: ${svc['usd']:.4f}")
        if not cost["top_services"]:
            lines.append("  - $0.0000 across all services")
    else:
        lines.append(f"  {cost['note']}")

    lines.extend(["", "Read-only scan complete. No AWS resources were modified or deleted."])
    return subject, "\n".join(lines)


def lambda_handler(event: dict, _context=None, *, ec2_client=None, ce_client=None, sns_client=None) -> dict:
    region = os.environ.get("AWS_REGION", "us-east-1")
    ec2 = ec2_client or _boto3_client("ec2", region)
    ce = ce_client or _boto3_client("ce", "us-east-1")
    sns = sns_client or _boto3_client("sns", region)

    ebs = scan_unattached_ebs(ec2)
    eips = scan_unused_eips(ec2)
    cost = fetch_recent_cost(ce)

    subject, message = format_finops_report(region, ebs, eips, cost)
    topic_arn = os.environ["SNS_TOPIC_ARN"]
    resp = sns.publish(TopicArn=topic_arn, Subject=subject, Message=message)

    return {
        "report_sent": True,
        "message_id": resp.get("MessageId"),
        "region": region,
        "unattached_ebs_count": len(ebs),
        "unused_eip_count": len(eips),
        "cost_explorer_available": cost["available"],
    }
