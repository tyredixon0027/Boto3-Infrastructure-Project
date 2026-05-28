# AWS Infrastructure Automation & Cost Optimization Tool

A boto3-powered Python script that audits your AWS environment and surfaces cost-saving opportunities across EC2, S3, EBS, and RDS.

---

## What It Does

| Service | Checks |
|---------|--------|
| **EC2** | Stopped instances, idle instances (low CPU) |
| **S3** | Large buckets (>100 GB), missing versioning |
| **EBS** | Unattached volumes still incurring storage costs |
| **RDS** | Idle databases, single-AZ deployments |

---

## Requirements

Install dependencies:
pip install boto3

Configure credentials:
aws configure

---

## Usage

python aws_cost_optimizer.py

---

## Author

Ty-re Dixon
