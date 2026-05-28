"""
AWS Infrastructure Automation & Cost Optimization Tool
Author: Ty-re Dixon
Description: Automates AWS infrastructure auditing and identifies cost-saving opportunities
             across EC2, S3, RDS, and EBS resources.
"""

import boto3
import json
import csv
from datetime import datetime, timezone, timedelta
from botocore.exceptions import ClientError, NoCredentialsError


#
# CONFIG
# 
REGION = "us-east-1"
IDLE_CPU_THRESHOLD = 5.0        # % average CPU — below this = idle EC2
IDLE_DAYS_LOOKBACK = 7          # Days to evaluate CPU metrics
LARGE_S3_BUCKET_GB = 100        # GB threshold to flag large buckets
OUTPUT_FILE = "cost_report.csv"


#
# SESSION
# 
def get_session(region=REGION):
    return boto3.Session(region_name=region)


# 
# EC2 — Find idle and stopped instances
#
def audit_ec2(session):
    ec2 = session.client("ec2")
    cloudwatch = session.client("cloudwatch")
    findings = []

    print("\n[EC2] Auditing instances...")

    try:
        paginator = ec2.get_paginator("describe_instances")
        for page in paginator.paginate():
            for reservation in page["Reservations"]:
                for instance in reservation["Instances"]:
                    instance_id = instance["InstanceId"]
                    state = instance["State"]["Name"]
                    instance_type = instance["InstanceType"]
                    name = next(
                        (tag["Value"] for tag in instance.get("Tags", []) if tag["Key"] == "Name"),
                        "Unnamed"
                    )

                    if state == "stopped":
                        findings.append({
                            "service": "EC2",
                            "resource_id": instance_id,
                            "resource_name": name,
                            "issue": "Instance is STOPPED but still incurring EBS costs",
                            "recommendation": "Terminate if unused or create an AMI and terminate",
                            "estimated_saving": "Varies (EBS storage costs)",
                        })
                        print(f"  ⚠️  Stopped: {instance_id} ({name})")
                        continue

                    if state == "running":
                        end = datetime.now(timezone.utc)
                        start = end - timedelta(days=IDLE_DAYS_LOOKBACK)

                        metrics = cloudwatch.get_metric_statistics(
                            Namespace="AWS/EC2",
                            MetricName="CPUUtilization",
                            Dimensions=[{"Name": "InstanceId", "Value": instance_id}],
                            StartTime=start,
                            EndTime=end,
                            Period=86400,
                            Statistics=["Average"],
                        )

                        datapoints = metrics.get("Datapoints", [])
                        if datapoints:
                            avg_cpu = sum(d["Average"] for d in datapoints) / len(datapoints)
                            if avg_cpu < IDLE_CPU_THRESHOLD:
                                findings.append({
                                    "service": "EC2",
                                    "resource_id": instance_id,
                                    "resource_name": name,
                                    "issue": f"Low CPU utilization ({avg_cpu:.2f}% avg over {IDLE_DAYS_LOOKBACK} days)",
                                    "recommendation": f"Downsize {instance_type} or terminate if unused",
                                    "estimated_saving": "Up to 50%+ by rightsizing",
                                })
                                print(f"  ⚠️  Idle: {instance_id} ({name}) — {avg_cpu:.2f}% avg CPU")

    except ClientError as e:
        print(f"  [ERROR] EC2 audit failed: {e}")

    print(f"  ✅ EC2 audit complete — {len(findings)} finding(s)")
    return findings


#
# S3 — Find large or unversioned buckt
def audit_s3(session):
    s3 = session.client("s3")
    cloudwatch = session.client("cloudwatch")
    findings = []

    print("\n[S3] Auditing buckets...")

    try:
        buckets = s3.list_buckets().get("Buckets", [])

        for bucket in buckets:
            bucket_name = bucket["Name"]

            try:
                versioning = s3.get_bucket_versioning(Bucket=bucket_name)
                status = versioning.get("Status", "Disabled")
                if status != "Enabled":
                    findings.append({
                        "service": "S3",
                        "resource_id": bucket_name,
                        "resource_name": bucket_name,
                        "issue": "Versioning is not enabled",
                        "recommendation": "Enable versioning for data protection and compliance",
                        "estimated_saving": "Risk mitigation (no direct cost saving)",
                    })
            except ClientError:
                pass

            try:
                end = datetime.now(timezone.utc)
                start = end - timedelta(days=2)

                metrics = cloudwatch.get_metric_statistics(
                    Namespace="AWS/S3",
                    MetricName="BucketSizeBytes",
                    Dimensions=[
                        {"Name": "BucketName", "Value": bucket_name},
                        {"Name": "StorageType", "Value": "StandardStorage"},
                    ],
                    StartTime=start,
                    EndTime=end,
                    Period=86400,
                    Statistics=["Average"],
                )

                datapoints = metrics.get("Datapoints", [])
                if datapoints:
                    size_bytes = max(d["Average"] for d in datapoints)
                    size_gb = size_bytes / (1024 ** 3)

                    if size_gb > LARGE_S3_BUCKET_GB:
                        findings.append({
                            "service": "S3",
                            "resource_id": bucket_name,
                            "resource_name": bucket_name,
                            "issue": f"Large bucket ({size_gb:.2f} GB)",
                            "recommendation": "Apply S3 Intelligent-Tiering or lifecycle policies",
                            "estimated_saving": "Up to 90% on storage costs for cold data",
                        })
                        print(f"  ⚠️  Large bucket: {bucket_name} ({size_gb:.2f} GB)")

            except ClientError:
                pass

    except ClientError as e:
        print(f"  [ERROR] S3 audit failed: {e}")

    print(f"  ✅ S3 audit complete — {len(findings)} finding(s)")
    return findings


# �@
# EBS — Find unattached volumes
# 
def audit_ebs(session):
    ec2 = session.client("ec2")
    findings = []

    print("\n[EBS] Auditing volumes...")

    try:
        paginator = ec2.get_paginator("describe_volumes")
        for page in paginator.paginate(Filters=[{"Name": "status", "Values": ["available"]}]):
            for volume in page["Volumes"]:
                volume_id = volume["VolumeId"]
                size_gb = volume["Size"]
                volume_type = volume["VolumeType"]
                name = next(
                    (tag["Value"] for tag in volume.get("Tags", []) if tag["Key"] == "Name"),
                    "Unnamed"
                )

                findings.append({
                    "service": "EBS",
                    "resource_id": volume_id,
                    "resource_name": name,
                    "issue": f"Unattached volume ({size_gb} GB, {volume_type})",
                    "recommendation": "Snapshot and delete, or attach to an instance",
                    "estimated_saving": f"~${size_gb * 0.10:.2f}/month (gp2 rate)",
                })
                print(f"  ⚠️  Unattached: {volume_id} ({name}) — {size_gb} GB")

    except ClientError as e:
        print(f"  [ERROR] EBS audit failed: {e}")

    print(f"  ✅ EBS audit complete — {len(findings)} finding(s)")
    return findings


# 
# RDS — Find idle or single-AZ instances
# ��
def audit_rds(session):
    rds = session.client("rds")
    cloudwatch = session.client("cloudwatch")
    findings = []

    print("\n[RDS] Auditing database instances...")

    try:
        paginator = rds.get_paginator("describe_db_instances")
        for page in paginator.paginate():
            for db in page["DBInstances"]:
                db_id = db["DBInstanceIdentifier"]
                db_class = db["DBInstanceClass"]
                multi_az = db["MultiAZ"]

                if not multi_az:
                    findings.append({
                        "service": "RDS",
                        "resource_id": db_id,
                        "resource_name": db_id,
                        "issue": "Single-AZ deployment (no high availability)",
                        "recommendation": "Enable Multi-AZ for production workloads",
                        "estimated_saving": "Risk mitigation",
                    })

                end = datetime.now(timezone.utc)
                start = end - timedelta(days=IDLE_DAYS_LOOKBACK)

                metrics = cloudwatch.get_metric_statistics(
                    Namespace="AWS/RDS",
                    MetricName="DatabaseConnections",
                    Dimensions=[{"Name": "DBInstanceIdentifier", "Value": db_id}],
                    StartTime=start,
                    EndTime=end,
                    Period=86400,
                    Statistics=["Average"],
                )

                datapoints = metrics.get("Datapoints", [])
                if datapoints:
                    avg_connections = sum(d["Average"] for d in datapoints) / len(datapoints)
                    if avg_connections < 1:
                        findings.append({
                            "service": "RDS",
                            "resource_id": db_id,
                            "resource_name": db_id,
                            "issue": f"Idle RDS instance ({avg_connections:.2f} avg connections)",
                            "recommendation": "Stop or delete if unused. Consider Aurora Serverless.",
                            "estimated_saving": "Full instance cost eliminated",
                        })
                        print(f"  ⚠️  Idle DB: {db_id} ({db_class})")

    except ClientError as e:
        print(f"  [ERROR] RDS audit failed: {e}")

    print(f"  ✅ RDS audit complete — {len(findings)} finding(s)")
    return findings


#T�
# REPORT
# �@
def write_report(findings, output_file=OUTPUT_FILE):
    if not findings:
        print("\n✅ No findings. Your infrastructure looks clean!")
        return

    fieldnames = ["service", "resource_id", "resource_name", "issue", "recommendation", "estimated_saving"]

    with open(output_file, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(findings)

    print(f"\n📄 Report saved to: {output_file}")
    print(f"   Total findings: {len(findings)}")


def print_summary(findings):
    if not findings:
        return

    print("\n" + "=" * 60)
    print("  COST OPTIMIZATION SUMMARY")
    print("=" * 60)

    by_service = {}
    for f in findings:
        by_service.setdefault(f["service"], []).append(f)

    for service, items in by_service.items():
        print(f"\n  {service} — {len(items)} finding(s)")
        for item in items:
            print(f"    • [{item['resource_id']}] {item['issue']}")
            print(f"      → {item['recommendation']}")
            print(f"      💰 {item['estimated_saving']}")

    print("\n" + "=" * 60)


# ��
# MAIN
# 
def main():
    print("=" * 60)
    print("  AWS Infrastructure Automation & Cost Optimization Tool")
    print(f"  Region: {REGION}")
    print(f"  Run Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)

    try:
        session = get_session()
        sts = session.client("sts")
        identity = sts.get_caller_identity()
        print(f"\n✅ Authenticated as: {identity['Arn']}")

    except NoCredentialsError:
        print("\n❌ No AWS credentials found.")
        print("   Run 'aws configure' or set AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY env vars.")
        return

    all_findings = []
    all_findings.extend(audit_ec2(session))
    all_findings.extend(audit_s3(session))
    all_findings.extend(audit_ebs(session))
    all_findings.extend(audit_rds(session))

    print_summary(all_findings)
    write_report(all_findings)


if __name__ == "__main__":
    main()
