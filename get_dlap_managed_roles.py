#!/usr/bin/env python3

import os
import sys
import json
import glob
import fnmatch

if len(sys.argv) < 2:
    print("Usage:", sys.argv[0], "<s3-policy-file> ...")
    sys.exit(0)


#DLAP_BASE_DIR = "/Users/sgobbur/Work/Intuit/GIT/data-datalake/dlp-managed-policies"
DLAP_BASE_DIR = "."

DEFAULT_ROLES = [
    "PowerUser",
    "AppOps",
    "Developer",
    "ReadOnly",
    "data_analyst_dev",
    "data_analyst_prd",
    "data_engineer_dev",
    "data_engineer_prd",
    "DLInfrastructureRole",
    "sdm-s3-read-only",
    "DLM-resource-manager"
]

def get_stmt_attribute(stmt, attribute):
    if attribute == "Principal" and isinstance(stmt.get(attribute, []), dict):
        return get_stmt_attribute(stmt[attribute], "AWS")
    values = stmt.get(attribute, [])
    if not isinstance(values, list):
        values = [ stmt[attribute] ]
    return values

def is_platform_access_stmt(stmt, bucket_name):
    platform_roles = [
        "arn:aws:iam::739275435815:role/DatabricksClusterInstanceRole-prd",
        "arn:aws:iam::739275435815:role/DatabricksWarehouseInstanceRole-prd",
        "arn:aws:iam::008971676695:role/lakeformation-service-role",
        "arn:aws:iam::008971676695:role/unity-catalog-service-role",
        "arn:aws:iam::008971676695:role/catalog-sync-role",
        "arn:aws:iam::442042550220:role/DatabricksClusterInstanceRole-e2e",
        "arn:aws:iam::442042550220:role/DatabricksWarehouseInstanceRole-e2e",
        "arn:aws:iam::381491967307:role/lakeformation-service-role",
        "arn:aws:iam::381491967307:role/unity-catalog-service-role",
        "arn:aws:iam::381491967307:role/catalog-sync-role"
    ]
    platform_actions   = [ "s3:AbortMultipartUpload", "s3:DeleteObject", "s3:Get*", "s3:List*", "s3:PutObject" ]
    platform_resources = [ f"arn:aws:s3:::{bucket_name}", f"arn:aws:s3:::{bucket_name}/*" ]
    principals = get_stmt_attribute(stmt, "Principal")
    actions    = get_stmt_attribute(stmt, "Action")
    resources  = get_stmt_attribute(stmt, "Resource")
    return (stmt["Effect"] == "Allow") and \
           all(principal in platform_roles for principal in principals) and \
           all(action in platform_actions for action in actions) and \
           all(resource in platform_resources for resource in resources)


def is_orgwide_listbucket_stmt(stmt, bucket_name):
    principals = get_stmt_attribute(stmt, "Principal")
    actions    = get_stmt_attribute(stmt, "Action")
    resources  = get_stmt_attribute(stmt, "Resource")
    return (stmt["Effect"] == "Allow") and ("*" in principals) and \
           any(fnmatch.fnmatch('s3:ListBucket', action) for action in actions) and \
           (f"arn:aws:s3:::{bucket_name}" in resources)

def check_bucket_access(account_id, role_name, bucket_name):
    iam_policy_files = glob.glob(f"{DLAP_BASE_DIR}/data-lake/{account_id}/iam/{role_name}-dlm-policy*.json")
    for iam_policy_file in iam_policy_files:
        #print("CHECKING:", iam_policy_file)
        with open(iam_policy_file) as fd:
            iam_policy = json.load(fd)
            stmts = get_stmt_attribute(iam_policy, "Statement")
            for stmt in stmts:
                actions    = get_stmt_attribute(stmt, "Action")
                resources  = get_stmt_attribute(stmt, "Resource")
                if any(fnmatch.fnmatch('s3:GetObject', action) for action in actions) and \
                   any(resource.startswith(f"arn:aws:s3:::{bucket_name}/") for resource in resources):
                    return True

    #print(f"ROLE: {role_name} BUCKET: {bucket_name}")
    return False


print("bucketname,identityaccount,identityname,iam_policy_access_exists")

for s3_policy_file in sys.argv[1:]:

    all_principals = []
    bucket_name = s3_policy_file.split('/')[-2]
    with open(s3_policy_file) as fd:

        bucket_policy = json.load(fd)
        stmts = get_stmt_attribute(bucket_policy, "Statement")

        for stmt in stmts:

            if (stmt["Effect"] == "Deny") or \
               is_platform_access_stmt(stmt, bucket_name) or \
               is_orgwide_listbucket_stmt(stmt, bucket_name):
                continue

            principals = get_stmt_attribute(stmt, "Principal")
            actions    = get_stmt_attribute(stmt, "Action")
            #resources  = get_stmt_attribute(stmt, "Resource")

            if any(fnmatch.fnmatch('s3:GetObject', action) for action in actions):
                for principal in principals:
                    if principal.startswith("arn:aws:iam::"):
                        if principal.endswith(":root"):
                            account_id = principal.split(':')[4]
                            iam_policy_files = glob.glob(f"{DLAP_BASE_DIR}/data-lake/{account_id}/iam/*-dlm-policy.json")
                            for iam_policy_file in iam_policy_files:
                                role_name = iam_policy_file.split('/')[-1][:-16]
                                if (role_name in DEFAULT_ROLES) or role_name.startswith("emr-ec2-profile"):
                                    pass
                                elif f"{account_id}:{role_name}" not in all_principals:
                                    all_principals.append(f"{account_id}:{role_name}")
                        elif ":role/" in principal:
                            account_id = principal.split(':')[4]
                            role_name = principal.split('/')[-1]
                            if (role_name in DEFAULT_ROLES) or role_name.startswith("emr-ec2-profile"):
                                pass
                            else:
                                iam_policy_file = f"{DLAP_BASE_DIR}/data-lake/{account_id}/iam/{role_name}-dlm-policy.json"
                                if os.path.exists(iam_policy_file) and f"{account_id}:{role_name}" not in all_principals:
                                    all_principals.append(f"{account_id}:{role_name}")
                        else:
                            print(f"ERROR - invalid principal {principal}")
                            sys.exit(1)
                    else:
                        print(f"ERROR - invalid principal {principal}")
                        sys.exit(1)


    for principal in all_principals:
        account_id, role_name = principal.split(':')
        iam_policy_access_exists = check_bucket_access(account_id, role_name, bucket_name)
        print(f"{bucket_name},{account_id},{role_name},{iam_policy_access_exists}")

