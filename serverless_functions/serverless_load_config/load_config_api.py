import json
import boto3
from datetimeencoder import DateTimeEncoder
from botocore.exceptions import ClientError

def handler(event, context):
    ssm = boto3.client("ssm")
    ca_name = event["ca"]
    base = f"/ca/config/{ca_name}"

    parameters_with_ca_name = ssm.get_parameters_by_path(
        Path = base,
        Recursive = False,
        MaxResults = 1
    )

    if len(parameters_with_ca_name.get("Parameters", [])) == 0: 
        return {
            "statusCode": 400,
            "error": "ca does not exist"
        }

    key_alias = ssm.get_parameter(
        Name = f"{base}/key_alias"
    )["Parameter"]["Value"]

    distinguished_name = ssm.get_parameter(
        Name = f"{base}/distinguished_name"
    )["Parameter"]["Value"]

    profile = ssm.get_parameter(
        Name = f"{base}/profile"
    )["Parameter"]["Value"]

    ca_cert = ssm.get_parameter(
        Name = f"{base}/crt"
    )["Parameter"]["Value"]

    config = {
        "key_alias": json.loads(key_alias),
        "distinguished_name": json.loads(distinguished_name),
        "profile": json.loads(profile),
        "ca_cert": json.loads(ca_cert)
    }

    return {
        'statusCode': 200,
        'body': json.dumps(config, cls=DateTimeEncoder)
    }