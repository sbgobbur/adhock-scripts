#!/usr/bin/env python3

import os
import sys
import json
import csv

DBX_TABLE_BUCKETS = "dbx_table_buckets.csv"

DLAP_BASE_DIR = "."

# Download the latest roles.csv for both prd/e2e from below S3 buckets
# these buckets are in dl-prd & dl-dev accounts respectively
# s3://idp-cloudtrail-access-logs/arn-uid-mapping/YYYY-mm-dd/roles.csv               => roles-prd.csv
# s3://idp-cloudtrail-access-logs-data-lake-e2e/arn-uid-mapping/YYYY-mm-dd/roles.csv => roles-e2e.csv
PRD_ROLES_CSV = "roles-prd.csv"
E2E_ROLES_CSV = "roles-e2e.csv"

# Use latest dl_accounts.csv
# https://github.intuit.com/data-datalake/data_lake_terraform/blob/develop/terraform/accounts/dl_accounts.csv
DL_ACCOUNTS = "dl_accounts.csv"

# account_id,profile,status,type,name,l1_name,l2_name,bu_name,bu_desc,asset_id,jira_proj,contact,requested_by,created_date
#   1 status
# 389 AVAILABLE
#   4 SUNSET

DL_acc_map = {}
with open(DL_ACCOUNTS) as fd:
    reader = csv.DictReader(fd)
    for line in reader:
        account_id = line["account_id"]
        DL_acc_map[account_id] = line["status"]

def get_stmt_attribute(stmt, attribute):
    if attribute == "Principal" and isinstance(stmt.get(attribute, []), dict):
        return get_stmt_attribute(stmt[attribute], "AWS")
    values = stmt.get(attribute, [])
    if not isinstance(values, list):
        values = [ stmt[attribute] ]
    return values


Role_arn_map = {}
for roles_csv in [PRD_ROLES_CSV, E2E_ROLES_CSV]:
    with open(roles_csv) as fd:
        for line in fd:
            role_id, role_arn = line.strip().split(',')[:2]
            Role_arn_map[role_arn] = role_id

Results_map = {}

# env,account_id,bucket_name
with open(DBX_TABLE_BUCKETS) as fd:
    reader = csv.DictReader(fd)
    for line in reader:
        account_id = line["account_id"]
        bucket_name = line["bucket_name"]
        bucket_dir = f"{DLAP_BASE_DIR}/data-lake/{account_id}/s3/{bucket_name}"
        policy_file = f"{bucket_dir}/{bucket_name}.json"

        if not os.path.isfile(policy_file):
            #print("NO_SUCH_DLAP_BUCKET:", policy_file)
            continue

        bucket_policy = {}
        with open(policy_file) as fd2:

            bucket_policy = json.load(fd2)
            stmts = get_stmt_attribute(bucket_policy, "Statement")

            for stmt in stmts:
                principals = get_stmt_attribute(stmt, "Principal")
                for principal in principals:
                    if principal.startswith("arn:aws:iam::"):
                        account_id = principal.split(':')[4]
                        if account_id in DL_acc_map:
                            if DL_acc_map[account_id] == "SUNSET":
                                if principal.endswith(":root") or ":role/" in principal:
                                    if bucket_name not in Results_map:
                                        Results_map[bucket_name] = {}
                                    if "SUNSETTED_ACCOUNT" not in Results_map:
                                        Results_map[bucket_name]["SUNSETTED_ACCOUNT"] = []
                                    Results_map[bucket_name]["SUNSETTED_ACCOUNT"].append(principal)
                            else:
                                if ":role/" in principal:
                                    if principal not in Role_arn_map:
                                        if bucket_name not in Results_map:
                                            Results_map[bucket_name] = {}
                                        if "DELETED_ROLE" not in Results_map:
                                            Results_map[bucket_name]["DELETED_ROLE"] = []
                                        Results_map[bucket_name]["DELETED_ROLE"].append(principal)


if Results_map:
    print(json.dumps(Results_map, indent=2))
else:
    print("No deleted or sunsetted DL account roles found")
