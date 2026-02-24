import boto3
import json
import datetime
from cryptography.hazmat.primitives import hashes, serialization
from rsa_kms_signer import KMSPrivateKey
from cryptography import x509 
from cryptography.x509.oid import NameOID
from datetimeencoder import DateTimeEncoder
from botocore.exceptions import ClientError


def handler(event, context):
    if "ca" not in event or len(event["ca"]) == 0: 
        return {
            "statusCode": 400,
            "error": "certificate authority not specified" 
        }
    elif "csr" not in event or len(event["csr"]) == 0:
        return {
            "statusCode": 400,
            "error": "csr not sent" 
        }
    
    lambda_client = boto3.client("lambda")

    response = lambda_client.invoke(
        FunctionName = "load_config_api_lambda",
        InvocationType = "RequestResponse",
        Payload = json.dumps(event).encode()
    )

    response_payload_raw = response["Payload"].read()
    load_config_api_lambda_response = json.loads(response_payload_raw)

    if load_config_api_lambda_response.get("statusCode") == 400:
        return load_config_api_lambda_response
    
    load_config_api_lambda_response_body = load_config_api_lambda_response.get("body")

    if load_config_api_lambda_response_body is None:
        return { 
            "statusCode": 500, 
            "error": "Missing 'body' in response from config loader" 
        }
    
    ca_config = json.loads(load_config_api_lambda_response_body)
    
    csr_raw = event["csr"]
    ca_crt_raw = json.loads(load_config_api_lambda_response_body)["ca_cert"]["crt"]
    if isinstance(csr_raw, str) and isinstance(ca_crt_raw, str):
        csr_raw = csr_raw.encode()
        ca_crt_raw = ca_crt_raw.encode()

    csr = x509.load_pem_x509_csr(csr_raw) # check for invalid certs
    ca_crt = x509.load_pem_x509_certificate(ca_crt_raw)

    kms_client = boto3.client("kms")
    key_alias = ca_config["key_alias"]["key_alias"]
    try:
        kms_client.describe_key(KeyId=key_alias)
    except ClientError as e:
        return {
            "statusCode": 400,
            "error": str(e)
        }
    
    kms_ca_key = KMSPrivateKey(kms_client, key_alias)

    issuer_subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, ca_config["distinguished_name"]["C"]),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ca_config["distinguished_name"]["O"]),
        x509.NameAttribute(NameOID.COMMON_NAME, ca_config["distinguished_name"]["CN"]),
    ])

    csr_subject = csr.subject
    ca_profile = ca_config["profile"]

    crt = x509.CertificateBuilder().subject_name(
        csr_subject
    ).issuer_name(
        issuer_subject
    ).public_key(
        csr.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.now(datetime.timezone.utc)
    ).not_valid_after(
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=ca_profile.get("validity_days", 365))
    )
    
    try:
        san_ext = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        crt = crt.add_extension(
            san_ext.value,
            critical=False
        )
    except x509.ExtensionNotFound:
        pass

    crt = crt.add_extension(
        x509.BasicConstraints(ca=False, path_length=None),
        critical=True
    )
    
    key_usage_cfg = ca_profile.get("keyUsage", {})
    crt = crt.add_extension(
        x509.KeyUsage(**key_usage_cfg),
        critical=True
    )

    eku_map = {
        "CLIENT_AUTH": x509.ExtendedKeyUsageOID.CLIENT_AUTH,
        "SERVER_AUTH": x509.ExtendedKeyUsageOID.SERVER_AUTH,
        "CODE_SIGNING": x509.ExtendedKeyUsageOID.CODE_SIGNING,
        "EMAIL_PROTECTION": x509.ExtendedKeyUsageOID.EMAIL_PROTECTION,
        "TIME_STAMPING": x509.ExtendedKeyUsageOID.TIME_STAMPING
    }
    eku_array = ca_profile.get("extendedKeyUsage", [])
    ekus = [eku_map[e] for e in eku_array if e in eku_map]
    if ekus:
        crt = crt.add_extension(
            x509.ExtendedKeyUsage(ekus), 
            critical=False
        )

    crt = crt.add_extension(
        x509.SubjectKeyIdentifier.from_public_key(csr.public_key()),
        critical = False
    )

    crt = crt.add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(
            ca_crt.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        ),
        critical = False
    )

    crt = crt.sign(kms_ca_key, hashes.SHA256())

    crt_pem = crt.public_bytes(serialization.Encoding.PEM).decode()
    ca_crt_pem = ca_crt.public_bytes(serialization.Encoding.PEM).decode()
    final_crt = f"{crt_pem}{ca_crt_pem}"

    crt_push_payload = {
        "action": "push",
        "serial": str(crt.serial_number),
        "common_name": str(crt.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value),
        "pem": str(crt_pem),
        "expires_at": crt.not_valid_after.isoformat()
    }

    crt_push_status = lambda_client.invoke(
        FunctionName = "certificates_db_operations",
        InvocationType = "RequestResponse",
        Payload = json.dumps(crt_push_payload).encode()
    )

    return {
        "statusCode": 200,
        "body": json.dumps({"certificate": final_crt}) 
    }