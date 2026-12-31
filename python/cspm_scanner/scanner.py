import json
from typing import Any, Dict, List, Optional

import boto3
from botocore.exceptions import ClientError

DANGEROUS_PORTS = {22, 3389}
EXCEPTION_TAG_KEY = "SecurityException"
EXCEPTION_TAG_VALUE = "approved"


def has_security_exception(tags: List[Dict[str, str]]) -> bool:
    """EC2/S3 태그 목록에 SecurityException=approved가 있는지 확인한다."""
    for tag in tags or []:
        if (
            tag.get("Key") == EXCEPTION_TAG_KEY
            and tag.get("Value") == EXCEPTION_TAG_VALUE
        ):
            return True
    return False


def _is_port_exposed(permission: Dict[str, Any], target_ports: set[int]) -> bool:
    """단일 보안 그룹 인바운드 규칙이 위험 포트를 포함하는지 판별한다."""
    ip_protocol = str(permission.get("IpProtocol", ""))
    if ip_protocol == "-1":
        return True

    from_port = permission.get("FromPort")
    to_port = permission.get("ToPort")
    if from_port is None or to_port is None:
        return False

    return any(from_port <= port <= to_port for port in target_ports)


def scan_security_groups(
    ec2_client: Any,
    dangerous_ports: Optional[set[int]] = None,
) -> List[Dict[str, Any]]:
    """0.0.0.0/0 또는 ::/0 으로 위험 포트가 열린 보안 그룹을 탐지한다."""
    target_ports = dangerous_ports or DANGEROUS_PORTS
    findings: List[Dict[str, Any]] = []

    response = ec2_client.describe_security_groups()
    for sg in response.get("SecurityGroups", []):
        sg_id = sg.get("GroupId", "unknown")
        sg_name = sg.get("GroupName", "unknown")
        tags = sg.get("Tags", [])
        exempted = has_security_exception(tags)

        for perm in sg.get("IpPermissions", []):
            if not _is_port_exposed(perm, target_ports):
                continue

            cidrs = [r.get("CidrIp") for r in perm.get("IpRanges", [])]
            cidrs_v6 = [r.get("CidrIpv6") for r in perm.get("Ipv6Ranges", [])]
            open_public = "0.0.0.0/0" in cidrs or "::/0" in cidrs_v6

            if not open_public:
                continue

            findings.append(
                {
                    "resource_type": "security_group",
                    "resource_id": sg_id,
                    "resource_name": sg_name,
                    "status": "EXEMPTED" if exempted else "NON_COMPLIANT",
                    "reason": (
                        f"Public CIDR exposed port range "
                        f"{perm.get('FromPort', 'ALL')}-{perm.get('ToPort', 'ALL')}"
                    ),
                }
            )
            break  # 동일 SG 중복 보고 방지

    return findings


def _get_bucket_tags(s3_client: Any, bucket_name: str) -> List[Dict[str, str]]:
    """S3 버킷 태그 조회 (태그가 없을 때 발생하는 예외를 빈 리스트로 처리)."""
    try:
        res = s3_client.get_bucket_tagging(Bucket=bucket_name)
        return res.get("TagSet", [])
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "NoSuchTagSet":
            return []
        raise


def scan_s3_buckets(s3_client: Any) -> List[Dict[str, Any]]:
    """퍼블릭 액세스 차단이 미흡한 S3 버킷을 탐지한다."""
    findings: List[Dict[str, Any]] = []
    buckets = s3_client.list_buckets().get("Buckets", [])

    for bucket in buckets:
        bucket_name = bucket.get("Name", "unknown")
        is_compliant = False

        try:
            pab = s3_client.get_public_access_block(Bucket=bucket_name)
            cfg = pab.get("PublicAccessBlockConfiguration", {})
            is_compliant = all(
                [
                    cfg.get("BlockPublicAcls", False),
                    cfg.get("IgnorePublicAcls", False),
                    cfg.get("BlockPublicPolicy", False),
                    cfg.get("RestrictPublicBuckets", False),
                ]
            )
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code != "NoSuchPublicAccessBlockConfiguration":
                raise
            is_compliant = False

        if is_compliant:
            continue

        tags = _get_bucket_tags(s3_client, bucket_name)
        exempted = has_security_exception(tags)

        findings.append(
            {
                "resource_type": "s3_bucket",
                "resource_id": bucket_name,
                "resource_name": bucket_name,
                "status": "EXEMPTED" if exempted else "NON_COMPLIANT",
                "reason": "S3 Public Access Block is missing or partially disabled",
            }
        )

    return findings


def run_scan(
    ec2_client: Optional[Any] = None,
    s3_client: Optional[Any] = None,
    region_name: str = "ap-northeast-2",
) -> Dict[str, Any]:
    """CSPM 스캔 실행 진입점 (로컬 테스트 시 Mock 클라이언트 주입 가능)."""
    ec2 = ec2_client or boto3.client("ec2", region_name=region_name)
    s3 = s3_client or boto3.client("s3", region_name=region_name)

    sg_findings = scan_security_groups(ec2)
    s3_findings = scan_s3_buckets(s3)
    all_findings = sg_findings + s3_findings

    return {
        "summary": {
            "total_findings": len(all_findings),
            "non_compliant": sum(1 for f in all_findings if f["status"] == "NON_COMPLIANT"),
            "exempted": sum(1 for f in all_findings if f["status"] == "EXEMPTED"),
        },
        "findings": all_findings,
    }


if __name__ == "__main__":
    print(json.dumps(run_scan(), indent=2, ensure_ascii=False))