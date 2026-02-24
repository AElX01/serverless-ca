import boto3
import argparse
import json
from cryptography.hazmat.primitives import hashes, serialization
from key_backend.rsa_kms_signer import KMSPrivateKey
from cryptography import x509 
from cryptography.x509.oid import NameOID
from botocore.exceptions import (
    ClientError,
    NoCredentialsError,
    PartialCredentialsError,
    ParamValidationError,
    EndpointConnectionError
)
# pip install botocore[crt]
# add try except to avoid aws login errors

lambda_client = boto3.client("lambda")


def invoke_function(function_name, payload):
    try:
        function_response = lambda_client.invoke(
            FunctionName = function_name,
            InvocationType = "RequestResponse",
            Payload = json.dumps(payload).encode()
        )
    except NoCredentialsError:
        print("No AWS credentials found")

    except PartialCredentialsError:
        print("Incomplete AWS credentials")

    except ParamValidationError as e:
        print(f"Invalid invoke() parameters: {e}")

    except EndpointConnectionError:
        print("Could not connect to AWS endpoint (network issue or wrong region?)")

    except ClientError as e:
        print(f"AWS returned an error: {e.response['Error']}")

    except Exception as e:
        print(f"Unexpected error: {e}")

    return function_response["Payload"].read().decode()

def generate_ca_csr(args):
    key_alias = args.key
    kms_client = boto3.client("kms")
    ssm_client = boto3.client("ssm")
    base = f"/ca/config/{key_alias.split('/')[1].split('_')[0]}_ca"

    try: 
        kms_client.describe_key(KeyId=key_alias)
    except:
        print(f"{key_alias} not found")

    kms_key = KMSPrivateKey(kms_client, key_alias)

    distinguished_name = ssm_client.get_parameter(
        Name = f"{base}/distinguished_name"
    )["Parameter"]["Value"]

    country_name = json.loads(distinguished_name)["C"]
    organization_name = json.loads(distinguished_name)["O"]
    common_name = json.loads(distinguished_name)["CN"]

    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, country_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization_name),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])).sign(private_key=kms_key, algorithm=hashes.SHA256())

    with open(f"{key_alias.split('/')[1].split('_')[0]}-ca.csr", "wb") as csr_file:
        csr_file.write(csr.public_bytes(serialization.Encoding.PEM))

def revoke_crt(args):
    with open(args.certificate, "rb") as crt_file:
        crt = x509.load_pem_x509_certificate(crt_file.read())

    payload = {
        "action": "revoke",
        "serial": str(crt.serial_number),
        "payload": args.reason
    }

    print(invoke_function("certificates_db_operations", payload))

def main():
    parser = argparse.ArgumentParser(
        description="Script to generate a CA CSR"
    )
    subparser = parser.add_subparsers(
        dest="command", help="action to perform"
    )

    parser_request = subparser.add_parser("create-csr", help="create a certificate signing request")
    parser_request.add_argument("-k", "--key", 
                        required=True,
                        help="KMS key alias"
    )
    parser_request.set_defaults(func=generate_ca_csr)

    parser_revoke = subparser.add_parser("revoke-crt", help="revoke a certificate")
    parser_revoke.add_argument("-c", "--certificate", 
                        required=True,
                        help="path to certificate to revoke"
    )
    parser_revoke.add_argument("-r", "--reason", 
                        help="reason of revocation"
    )
    parser_revoke.set_defaults(func=revoke_crt)

    args = parser.parse_args()

    if hasattr(args, "func"):
        args.func(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()