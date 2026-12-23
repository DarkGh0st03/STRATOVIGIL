# SPDX-License-Identifier: AGPL-3.0-or-later
"""Creates the synthetic account in the emulator, before a record run.

Runs only on the isolated network, against http://moto:5000. Account
123456789012 (the emulator's default), region us-east-1. Everything is
invented; nothing here is a statement about what AWS would allow.

  t2-*   a role that may pass one EC2 role and start instances; the EC2 role
         has an administrator policy and an instance profile
  t3-*   a public instance whose role may assume a role that reads a tagged
         bucket
  t3c-*  the same shape with the assume-role permission in the other direction
  ecr    one repository with one image, which exercises the asynchronous client
"""

import json
import sys
import urllib.request

import boto3
from botocore.config import Config

ACCOUNT = "123456789012"
REGION = "us-east-1"
MOTO = "http://moto:5000"

# Repeatable identifiers.
urllib.request.urlopen(urllib.request.Request(f"{MOTO}/moto-api/seed?a=42", method="POST"), timeout=10).close()

sess = boto3.session.Session(
    aws_access_key_id="testing", aws_secret_access_key="testing", region_name=REGION
)
cfg = Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1})
iam = sess.client("iam", endpoint_url=MOTO, config=cfg)
ec2 = sess.client("ec2", endpoint_url=MOTO, config=cfg)
s3 = sess.client("s3", endpoint_url=MOTO, config=cfg)


def doc(statements):
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


EC2_TRUST = doc(
    [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]
)
ROOT_TRUST = doc(
    [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}, "Action": "sts:AssumeRole"}]
)
EC2_AND_ROOT_TRUST = doc(
    [
        {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"},
        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}, "Action": "sts:AssumeRole"},
    ]
)


def role(name, trust, inline=None, managed=None, profile=False):
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust, Path="/")
    for pname, pdoc in (inline or {}).items():
        iam.put_role_policy(RoleName=name, PolicyName=pname, PolicyDocument=pdoc)
    for arn in managed or []:
        iam.attach_role_policy(RoleName=name, PolicyArn=arn)
    if profile:
        iam.create_instance_profile(InstanceProfileName=f"{name}-profile")
        iam.add_role_to_instance_profile(InstanceProfileName=f"{name}-profile", RoleName=name)
    return f"arn:aws:iam::{ACCOUNT}:role/{name}"


def bucket(name):
    s3.create_bucket(Bucket=name)
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": "DataClassification", "Value": "Sensitive"}]}
    )
    s3.put_object(Bucket=name, Key="customer-records.csv", Body=b"id,name\n1,synthetic\n")


# ---------------------------------------------------------------- T2a
role("t2-admin-ec2", EC2_TRUST, managed=["arn:aws:iam::aws:policy/AdministratorAccess"], profile=True)
role(
    "t2-dev",
    ROOT_TRUST,
    inline={
        "t2-dev-launch": doc(
            [
                {"Effect": "Allow", "Action": "iam:PassRole", "Resource": f"arn:aws:iam::{ACCOUNT}:role/t2-admin-ec2"},
                {"Effect": "Allow", "Action": "ec2:RunInstances", "Resource": "*"},
            ]
        )
    },
)

# ---------------------------------------------------------------- T3a
role(
    "t3-reader",
    ROOT_TRUST,
    inline={"t3-reader-s3": doc([{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::t3-sensitive/*"}])},
)
role(
    "t3-app",
    EC2_TRUST,
    inline={"t3-app-assume": doc([{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": f"arn:aws:iam::{ACCOUNT}:role/t3-reader"}])},
    profile=True,
)
bucket("t3-sensitive")

# ---------------------------------------------------------------- T3c
role(
    "t3c-reader",
    ROOT_TRUST,
    inline={
        "t3c-reader-policy": doc(
            [
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::t3c-sensitive/*"},
                {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": f"arn:aws:iam::{ACCOUNT}:role/t3c-app"},
            ]
        )
    },
)
role("t3c-app", EC2_AND_ROOT_TRUST, profile=True)  # no identity policy at all
bucket("t3c-sensitive")

# ---------------------------------------------------------------- ECR
ecr = sess.client("ecr", endpoint_url=MOTO, config=cfg)
ecr.create_repository(repositoryName="t-app")
_manifest = {
    "schemaVersion": 2,
    "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
    "config": {"mediaType": "application/vnd.docker.container.image.v1+json", "size": 7023,
               "digest": "sha256:" + "a" * 64},
    "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "size": 32654,
                "digest": "sha256:" + "b" * 64}],
}
ecr.put_image(repositoryName="t-app", imageManifest=json.dumps(_manifest), imageTag="v1")

# ---------------------------------------------------------------- network + instances
vpc_id = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"][0]["VpcId"]
subnet_id = sorted(
    ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["Subnets"],
    key=lambda s: s["AvailabilityZone"],
)[0]["SubnetId"]
sg_id = ec2.create_security_group(GroupName="t3-open-ssh", Description="T3 open SSH", VpcId=vpc_id)["GroupId"]
ec2.authorize_security_group_ingress(
    GroupId=sg_id,
    IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
)
image_id = sorted(i["ImageId"] for i in ec2.describe_images(Owners=["amazon"])["Images"])[0]

instances = {}
for name, profile in (("i-t3", "t3-app-profile"), ("i-t3c", "t3c-app-profile")):
    r = ec2.run_instances(
        ImageId=image_id,
        InstanceType="t3.micro",
        MinCount=1,
        MaxCount=1,
        IamInstanceProfile={"Name": profile},
        NetworkInterfaces=[
            {"DeviceIndex": 0, "SubnetId": subnet_id, "Groups": [sg_id], "AssociatePublicIpAddress": True}
        ],
        TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": name}]}],
    )
    instances[name] = r["Instances"][0]["InstanceId"]

desc = ec2.describe_instances(InstanceIds=list(instances.values()))
summary = {
    "account": ACCOUNT,
    "region": REGION,
    "vpc": vpc_id,
    "subnet": subnet_id,
    "security_group": sg_id,
    "image": image_id,
    "instances": {
        i["InstanceId"]: {
            "public_ip": i.get("PublicIpAddress"),
            "profile": i.get("IamInstanceProfile", {}).get("Arn"),
            "state": i["State"]["Name"],
        }
        for res in desc["Reservations"]
        for i in res["Instances"]
    },
    "roles": sorted(r["RoleName"] for r in iam.list_roles()["Roles"] if r["RoleName"].startswith("t")),
    "buckets": sorted(b["Name"] for b in s3.list_buckets()["Buckets"]),
    "ecr_images": ecr.list_images(repositoryName="t-app")["imageIds"],
}
json.dump(summary, sys.stdout, indent=2, default=str)
print()
