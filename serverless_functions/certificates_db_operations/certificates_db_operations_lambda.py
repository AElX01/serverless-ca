import json
import boto3
import time
from datetime import datetime, timezone
from cryptography.x509 import load_pem_x509_certificate


dynamo_db_resource = boto3.resource("dynamodb")
TABLE_NAME = "serverless_ca_issued_certificates" 
table = dynamo_db_resource.Table(TABLE_NAME)

def push(serial, common_name, pem, expires_at_iso):
    expires_epoch = int(datetime.fromisoformat(expires_at_iso).replace(tzinfo=timezone.utc).timestamp())

    table.put_item(Item={
        "certificate_serial_number": serial,
        "issued_to": common_name,
        "issued_at": datetime.now(timezone.utc).isoformat(),
        "status": "valid",
        "pem": pem,
        "expires_at": expires_epoch
    })

    return {
        "statusCode": 200,
        "body": json.dumps({"serial":serial})
    }

def revoke_cert(serial, reason="unspecified"):
    now_iso = datetime.now(timezone.utc).isoformat()
    response = table.update_item(
        Key = {"certificate_serial_number": str(serial)},
        UpdateExpression = "SET #s = :status, revoked_at = :revoked, reason = :reason",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={
            ":status": "revoked",
            ":revoked": now_iso,
            ":reason": reason
        },
        ReturnValues="ALL_NEW"
    )

    return {"message": "Certificate revoked", "cert": response.get("Attributes")}


def get_cert_status(serial): 
    response = table.get_item(Key={"certificate_serial_number": serial})
    cert = response.get("Item")

    if not cert:
        return {"status": "not found", "serial": serial}
    

    return {"status": cert["status"], "serial": serial, "issued_to": cert["issued_to"]}


def handler(event, context):
    action = event.get("action")

    if action == "push":
        return push(
            serial = event["serial"],
            common_name = event["common_name"],
            pem = event["pem"],
            expires_at_iso = event["expires_at"]
        )
    
    elif action == "revoke":
        return revoke_cert(
            serial=event["serial"],
            reason=event.get("reason", "unspecified")
        )

    elif action == "get_status":
        return get_cert_status(
            serial=event["serial"], 
        )
    
    else:
        return {
            "error": f"Uknown action {action}"
        }