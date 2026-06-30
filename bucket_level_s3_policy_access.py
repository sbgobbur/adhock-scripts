#!/usr/bin/env python3

import os
import sys
import json
import csv
import fnmatch

CLEANUP_DELETED_ROLES = False

DBX_TABLE_BUCKETS = "dbx_table_buckets.csv"

#DLAP_BASE_DIR = "/Users/sgobbur/Work/Intuit/GIT/data-datalake/dlp-managed-policies"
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

DL_acc_map = {}
with open(DL_ACCOUNTS) as fd:
    reader = csv.DictReader(fd)
    for line in reader:
        account_id = line["account_id"]
        DL_acc_map[account_id] = line["status"]

Role_arn_map = {}
for roles_csv in [PRD_ROLES_CSV, E2E_ROLES_CSV]:
    with open(roles_csv) as fd:
        for line in fd:
            role_id, role_arn = line.strip().split(',')[:2]
            Role_arn_map[role_arn] = role_id


def is_dl_deleted_role(role_arn):
    global DL_acc_map
    global Role_arn_map

    if (not role_arn.startswith("arn:aws:iam::")) or \
       (not role_arn.split('/')[0].endswith(":role")):
        return False

    account_id = role_arn.split(':')[4]

    if (DL_acc_map.get(account_id, "NOT_FOUND") == "SUNSET") or \
       ((DL_acc_map.get(account_id, "NOT_FOUND") == "AVAILABLE") and (role_arn not in Role_arn_map)):
        return True

    return False


def cleanup_deleted_roles(principals):
    clean_princiapls = []
    for principal in principals:
        if not is_dl_deleted_role(principal):
            clean_princiapls.append(principal)

    return clean_princiapls

def is_deny_non_ssl_stmt(stmt):
    if (stmt["Effect"] == "Deny") and \
       stmt.get("Condition") and \
       stmt["Condition"].get("Bool") and \
       stmt["Condition"]["Bool"].get("aws:SecureTransport"):
        return True
    return False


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

def is_orgwide_getobject_stmt(stmt, bucket_name):
    principals = get_stmt_attribute(stmt, "Principal")
    actions    = get_stmt_attribute(stmt, "Action")
    resources  = get_stmt_attribute(stmt, "Resource")
    return (stmt["Effect"] == "Allow") and ("*" in principals) and \
           any(fnmatch.fnmatch('s3:GetObject', action) for action in actions) and \
           any(resource.startswith(f"arn:aws:s3:::{bucket_name}/") and len(resource) > len(f"arn:aws:s3:::{bucket_name}/") for resource in resources)


def get_orgwide_listbucket_stmt(bucket_name):
    return {
        "Effect": "Allow",
        "Principal": {
            "AWS": [
                "*"
            ]
        },
        "Action": [
            "s3:ListBucket"
        ],
        "Resource": [
            f"arn:aws:s3:::{bucket_name}"
        ],
        "Condition": {
            "ForAnyValue:StringLike": {
                "aws:PrincipalOrgID": [
                    "o-37g0ys4np6"
                ]
            }
        }
    }


def get_read_only_stmt(bucket_name, principals):
    return {
        "Effect": "Allow",
        "Principal": {
            "AWS": principals
        },
        "Action": [
            "s3:GetObject"
        ],
        "Resource": [
            f"arn:aws:s3:::{bucket_name}/*"
        ]
    }


def is_bucket_action(action):
    bucket_actions = [ "s3:ListBucket" ]
    bucket_action_prefixes = [ "s3:ListBucket", "s3:GetBucket", "s3:PutBucket", "s3:DeleteBucket" ]
    return any(action.startswith(action_prefix) for action_prefix in bucket_action_prefixes) or \
           ("Bucket" in action) or any(fnmatch.fnmatch(bucket_action, action) for bucket_action in bucket_actions)

def is_object_action(action):
    object_actions = [ "s3:GetObject", "s3:PutObject", "s3:DeleteObject" ]
    object_action_prefixes = [ "s3:GetObj", "s3:PutObj", "s3:DeleteObj" ]
    return any(action.startswith(action_prefix) for action_prefix in object_action_prefixes) or \
           ("Object" in action) or any(fnmatch.fnmatch(object_action, action) for object_action in object_actions)



# env,account_id,bucket_name
with open(DBX_TABLE_BUCKETS) as fd:
    reader = csv.DictReader(fd)
    for line in reader:
        env = line["env"]
        account_id = line["account_id"]
        bucket_name = line["bucket_name"]
        bucket_dir = f"{DLAP_BASE_DIR}/data-lake/{account_id}/s3/{bucket_name}"
        policy_file = f"{bucket_dir}/{bucket_name}.json"

        if not os.path.isfile(policy_file):
            #print("NO_SUCH_DLAP_BUCKET:", env, bucket_name)
            continue

        #if bucket_name == "iip-analytics-dwh":
        #    #print("BUCKET_OPEN_TO_ENTIRE_ORG:", env, bucket_name)
        #    continue

        #print("DLAP_BUCKET:", env, account_id, bucket_name)
        bucket_policy = {}
        NEW_STMTS = []
        read_only_principals = []

        deny_non_ssl_stmt_added = False

        with open(policy_file) as fd2:

            bucket_policy = json.load(fd2)
            stmts = get_stmt_attribute(bucket_policy, "Statement")

            if any(is_orgwide_getobject_stmt(stmt, bucket_name) for stmt in stmts):
                print("BUCKET_OPEN_TO_ENTIRE_ORG:", bucket_name)
                continue

            for stmt in stmts:
                if is_deny_non_ssl_stmt(stmt):
                    if not deny_non_ssl_stmt_added:
                        NEW_STMTS.append(stmt)
                        deny_non_ssl_stmt_added = True
                    continue

                if stmt["Effect"] == "Deny":
                    NEW_STMTS.append(stmt)
                    continue

                if "Condition" in stmt:
                    NEW_STMTS.append(stmt)
                    continue

                if is_platform_access_stmt(stmt, bucket_name):
                    NEW_STMTS.append(stmt)
                    continue

                if is_orgwide_listbucket_stmt(stmt, bucket_name):
                    # add it later
                    continue

                principals = get_stmt_attribute(stmt, "Principal")
                actions    = get_stmt_attribute(stmt, "Action")
                resources  = get_stmt_attribute(stmt, "Resource")

                actions.sort()
                orig_actions = ",".join(actions)

                if 's3:ListBucket' in actions:
                    actions = [action for action in actions if action != "s3:ListBucket"]
                    if not any(is_bucket_action(action) for action in actions):
                        resources = [resource for resource in resources if resource != f"arn:aws:s3:::{bucket_name}"]

                if not actions:
                    print(f"WARNING: No actions left after remvoing ListBucket action: {orig_actions}")
                    continue

                if not resources:
                    print(f"WARNING: No resources left after remvoing ListBucket action: {orig_actions}")
                    continue

                if any(fnmatch.fnmatch('s3:GetObject', action) for action in actions):

                    GetObject_action_removed = False
                    if 's3:GetObject' in actions:
                        actions = [action for action in actions if action != "s3:GetObject"]
                        GetObject_action_removed = True
                        if not any(is_object_action(action) for action in actions):
                            # remove_object_resources
                            resources = [resource for resource in resources if resource == f"arn:aws:s3:::{bucket_name}"]

                    if GetObject_action_removed or (f"arn:aws:s3:::{bucket_name}/*" not in resources):
                        for principal in principals:
                            if (principal not in read_only_principals) and \
                               (not principal.endswith(":role/sdm-s3-read-only")) and \
                               (not principal.startswith("arn:aws:iam::057939634295:")) and \
                               (not principal.startswith("arn:aws:iam::421193225978:")):
                                read_only_principals.append(principal)

                    if not actions:
                        print(f"WARNING: No actions left after remvoing GetObject action: {orig_actions}")
                        continue

                    if not resources:
                        print(f"WARNING: No resources left after remvoing GetObject action: {orig_actions}")
                        continue

                    actions.sort()
                    stmt["Action"] = actions

                    resources.sort()
                    stmt["Resource"] = resources

                if CLEANUP_DELETED_ROLES:
                    principals = get_stmt_attribute(stmt, "Principal")
                    clean_princiapls = cleanup_deleted_roles(principals)
                    if not clean_princiapls:
                        continue
                    stmt["Principal"]["AWS"] = clean_princiapls

                NEW_STMTS.append(stmt)

        # Finally add the org-level ListBucket & bucket-level GetObject stmts
        if not any(is_orgwide_listbucket_stmt(stmt, bucket_name) for stmt in NEW_STMTS):
            NEW_STMTS.append(get_orgwide_listbucket_stmt(bucket_name))

        if read_only_principals:
            print(f"DEBUG: {bucket_name} granting bucket-level read-only access to {len(read_only_principals)} princiapls")
            read_only_principals.sort()
            if CLEANUP_DELETED_ROLES:
                read_only_principals = cleanup_deleted_roles(read_only_principals)
            if read_only_principals:
                NEW_STMTS.append(get_read_only_stmt(bucket_name, read_only_principals))

        bucket_policy["Statement"] = NEW_STMTS

        with open(policy_file, "w") as fd3:
            print(json.dumps(bucket_policy, indent=2).replace('": ', '" : '), file=fd3)



