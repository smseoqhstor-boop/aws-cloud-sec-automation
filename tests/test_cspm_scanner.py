import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from botocore.exceptions import ClientError

# python/cspm_scanner 모듈 경로 추가
ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR / "python" / "cspm_scanner"))

from scanner import run_scan  # noqa: E402


class TestCspmScanner(unittest.TestCase):
    def test_detects_non_compliant_and_exempted_resources(self):
        mock_ec2 = MagicMock()
        mock_ec2.describe_security_groups.return_value = {
            "SecurityGroups": [
                {
                    "GroupId": "sg-risky-ssh",
                    "GroupName": "open-ssh-sg",
                    "Tags": [],
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22,
                            "ToPort": 22,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        }
                    ],
                },
                {
                    "GroupId": "sg-exempt-rdp",
                    "GroupName": "approved-rdp-sg",
                    "Tags": [{"Key": "SecurityException", "Value": "approved"}],
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 3389,
                            "ToPort": 3389,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        }
                    ],
                },
                {
                    "GroupId": "sg-safe-internal",
                    "GroupName": "internal-sg",
                    "Tags": [],
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22,
                            "ToPort": 22,
                            "IpRanges": [{"CidrIp": "10.0.0.0/16"}],
                        }
                    ],
                },
            ]
        }

        mock_s3 = MagicMock()
        mock_s3.list_buckets.return_value = {
            "Buckets": [
                {"Name": "public-risk-bucket"},
                {"Name": "exempt-public-bucket"},
                {"Name": "secure-private-bucket"},
            ]
        }

        def pab_side_effect(Bucket):
            if Bucket == "secure-private-bucket":
                return {
                    "PublicAccessBlockConfiguration": {
                        "BlockPublicAcls": True,
                        "IgnorePublicAcls": True,
                        "BlockPublicPolicy": True,
                        "RestrictPublicBuckets": True,
                    }
                }
            raise ClientError(
                {"Error": {"Code": "NoSuchPublicAccessBlockConfiguration", "Message": "None"}},
                "GetPublicAccessBlock",
            )

        def tag_side_effect(Bucket):
            if Bucket == "exempt-public-bucket":
                return {"TagSet": [{"Key": "SecurityException", "Value": "approved"}]}
            return {"TagSet": []}

        mock_s3.get_public_access_block.side_effect = pab_side_effect
        mock_s3.get_bucket_tagging.side_effect = tag_side_effect

        result = run_scan(ec2_client=mock_ec2, s3_client=mock_s3)

        self.assertEqual(result["summary"]["total_findings"], 4)
        self.assertEqual(result["summary"]["non_compliant"], 2)
        self.assertEqual(result["summary"]["exempted"], 2)

        status_map = {f["resource_id"]: f["status"] for f in result["findings"]}
        self.assertEqual(status_map["sg-risky-ssh"], "NON_COMPLIANT")
        self.assertEqual(status_map["sg-exempt-rdp"], "EXEMPTED")
        self.assertEqual(status_map["public-risk-bucket"], "NON_COMPLIANT")
        self.assertEqual(status_map["exempt-public-bucket"], "EXEMPTED")
        self.assertNotIn("sg-safe-internal", status_map)


if __name__ == "__main__":
    unittest.main(verbosity=2)