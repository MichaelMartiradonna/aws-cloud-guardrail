"""Offline unit tests for security_detector and finops_scanner Lambdas."""

from __future__ import annotations

import datetime as dt
import importlib.util
import os
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


sec = load_module("security_detector", "lambdas/security_detector/handler.py")
fin = load_module("finops_scanner", "lambdas/finops_scanner/handler.py")


class FakeSns:
    def __init__(self):
        self.published: list[dict] = []

    def publish(self, **kwargs):
        self.published.append(kwargs)
        return {"MessageId": "msg-test-001"}


class FakeBedrock:
    def __init__(self, fail: bool = False):
        self.fail = fail
        self.calls: list[dict] = []

    def converse(self, **kwargs):
        self.calls.append(kwargs)
        if self.fail:
            raise RuntimeError("AccessDeniedException")
        return {
            "output": {
                "message": {
                    "content": [{"text": "Opening SSH port 22 to 0.0.0.0/0 exposes the host to brute-force scans. Revoke immediately."}]
                }
            }
        }


class FakeEc2:
    def __init__(self, volumes: list[dict], addresses: list[dict]):
        self._volumes = volumes
        self._addresses = addresses

    def get_paginator(self, _name: str):
        volumes = self._volumes

        class _Pag:
            def paginate(self, **_kwargs):
                yield {"Volumes": volumes}

        return _Pag()

    def describe_addresses(self):
        return {"Addresses": self._addresses}


class FakeCe:
    def __init__(self, fail: bool = False):
        self.fail = fail

    def get_cost_and_usage(self, **_kwargs):
        if self.fail:
            raise RuntimeError("CostExplorerNotEnabled")
        return {
            "ResultsByTime": [
                {
                    "Groups": [
                        {"Keys": ["Amazon Bedrock"], "Metrics": {"UnblendedCost": {"Amount": "0.0021"}}},
                        {"Keys": ["AWS Lambda"], "Metrics": {"UnblendedCost": {"Amount": "0.0000"}}},
                    ]
                }
            ]
        }


def sg_event(cidr: str = "0.0.0.0/0", port: int = 22, ipv6: bool = False) -> dict:
    perm = {"ipProtocol": "tcp", "fromPort": port, "toPort": port}
    if ipv6:
        perm["ipv6Ranges"] = {"items": [{"cidrIpv6": cidr}]}
    else:
        perm["ipRanges"] = {"items": [{"cidrIp": cidr}]}
    return {
        "region": "us-east-1",
        "detail": {
            "eventName": "AuthorizeSecurityGroupIngress",
            "eventTime": "2026-11-30T17:00:00Z",
            "awsRegion": "us-east-1",
            "userIdentity": {"arn": "arn:aws:iam::000000000000:user/demo-operator"},
            "requestParameters": {
                "groupId": "sg-0123456789abcdef0",
                "ipPermissions": {"items": [perm]},
            },
        },
    }


class SecurityDetectorTests(unittest.TestCase):
    def setUp(self):
        os.environ["SNS_TOPIC_ARN"] = "arn:aws:sns:us-east-1:000000000000:test-alerts"

    def test_port_22_public_triggers_bedrock_and_sns_with_rollback_cli(self):
        sns = FakeSns()
        bedrock = FakeBedrock()
        res = sec.lambda_handler(sg_event("0.0.0.0/0", 22), sns_client=sns, bedrock_client=bedrock)
        self.assertTrue(res["alert_sent"])
        self.assertEqual(res["exposure_count"], 1)
        self.assertEqual(len(sns.published), 1)
        self.assertIn("Port 22", sns.published[0]["Subject"].replace("port 22", "Port 22"))
        self.assertIn(
            "aws ec2 revoke-security-group-ingress --group-id sg-0123456789abcdef0 --protocol tcp --port 22 --cidr 0.0.0.0/0 --region us-east-1",
            sns.published[0]["Message"],
        )

    def test_private_cidr_ignored(self):
        sns = FakeSns()
        bedrock = FakeBedrock()
        res = sec.lambda_handler(sg_event("10.0.0.0/16", 22), sns_client=sns, bedrock_client=bedrock)
        self.assertFalse(res["alert_sent"])
        self.assertEqual(sns.published, [])
        self.assertEqual(bedrock.calls, [])

    def test_bedrock_failure_still_delivers_sns_alert_with_fallback(self):
        sns = FakeSns()
        bedrock = FakeBedrock(fail=True)
        res = sec.lambda_handler(sg_event("::/0", 3389, ipv6=True), sns_client=sns, bedrock_client=bedrock)
        self.assertTrue(res["alert_sent"])
        self.assertIn("fallback", res["summary_source"])
        self.assertEqual(len(sns.published), 1)
        self.assertIn("CidrIpv6=::/0", sns.published[0]["Message"])

    def test_failed_api_call_with_error_code_is_ignored(self):
        sns = FakeSns()
        bedrock = FakeBedrock()
        ev = sg_event("0.0.0.0/0", 22)
        ev["detail"]["errorCode"] = "Client.UnauthorizedOperation"
        res = sec.lambda_handler(ev, sns_client=sns, bedrock_client=bedrock)
        self.assertFalse(res["alert_sent"])
        self.assertEqual(sns.published, [])

    def test_modify_security_group_rules_and_port_range_rollback(self):
        sns = FakeSns()
        bedrock = FakeBedrock()
        ev = {
            "region": "us-east-1",
            "detail": {
                "eventName": "ModifySecurityGroupRules",
                "eventTime": "2026-11-30T17:00:00Z",
                "awsRegion": "us-east-1",
                "userIdentity": {"arn": "arn:aws:iam::000000000000:user/operator"},
                "requestParameters": {
                    "ModifySecurityGroupRulesRequest": {
                        "GroupId": "sg-0123456789abcdef0",
                        "SecurityGroupRule": {
                            "SecurityGroupRule": {
                                "IpProtocol": "tcp",
                                "FromPort": 20,
                                "ToPort": 25,
                                "CidrIpv4": "0.0.0.0/0",
                            }
                        },
                    }
                },
            },
        }
        res = sec.lambda_handler(ev, sns_client=sns, bedrock_client=bedrock)
        self.assertTrue(res["alert_sent"])
        self.assertIn("FromPort=20,ToPort=25", res["rollback_commands"][0])

    def test_invalid_group_id_sanitized_against_injection(self):
        sns = FakeSns()
        bedrock = FakeBedrock()
        ev = sg_event("0.0.0.0/0", 22)
        ev["detail"]["requestParameters"]["groupId"] = "sg-123; rm -rf /"
        res = sec.lambda_handler(ev, sns_client=sns, bedrock_client=bedrock)
        self.assertEqual(res["group_id"], "invalid-sg-id")
        self.assertNotIn("rm -rf", res["rollback_commands"][0])


class FinOpsScannerTests(unittest.TestCase):
    def setUp(self):
        os.environ["SNS_TOPIC_ARN"] = "arn:aws:sns:us-east-1:000000000000:test-alerts"

    def test_detects_unattached_ebs_and_unused_eip_and_cost(self):
        ec2 = FakeEc2(
            volumes=[{"VolumeId": "vol-0abc123", "Size": 50, "VolumeType": "gp3", "AvailabilityZone": "us-east-1a"}],
            addresses=[
                {"AllocationId": "eipalloc-111", "PublicIp": "198.51.100.10"},
                {"AllocationId": "eipalloc-222", "PublicIp": "198.51.100.11", "AssociationId": "eipassoc-ok"},
            ],
        )
        ce = FakeCe()
        sns = FakeSns()
        res = fin.lambda_handler({}, ec2_client=ec2, ce_client=ce, sns_client=sns)
        self.assertTrue(res["report_sent"])
        self.assertEqual(res["unattached_ebs_count"], 1)
        self.assertEqual(res["unused_eip_count"], 1)
        msg = sns.published[0]["Message"]
        self.assertIn("vol-0abc123", msg)
        self.assertIn("eipalloc-111", msg)
        self.assertNotIn("eipalloc-222", msg)
        self.assertIn("$7.60/mo", msg)
        self.assertIn("Amazon Bedrock: $0.0021", msg)

    def test_clean_account_and_cost_explorer_fallback(self):
        ec2 = FakeEc2(volumes=[], addresses=[])
        ce = FakeCe(fail=True)
        sns = FakeSns()
        res = fin.lambda_handler({}, ec2_client=ec2, ce_client=ce, sns_client=sns)
        self.assertTrue(res["report_sent"])
        self.assertFalse(res["cost_explorer_available"])
        self.assertIn("0 zombie EBS volumes", sns.published[0]["Message"])


if __name__ == "__main__":
    unittest.main()
