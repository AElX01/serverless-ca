import boto3
import json
from argparse import ArgumentParser
from cryptography.hazmat.primitives import hashes, serialization
from cryptography import x509 
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from botocore.exceptions import (
    ClientError,
    NoCredentialsError,
    PartialCredentialsError,
    ParamValidationError,
    EndpointConnectionError
)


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


def extract_user_info(cert_type):
    info = {}
    info["C"] = input("Country Code (e.g. MX): ").strip()

    if cert_type == "web":
        info["CN"] = input("Common Name (e.g. server FQDN or YOUR name): ").strip()

        altnames = input("Enter SAN domains (e.g. domain.com, *.domain.com): ").split(",")
        info["SAN"] = [d.strip() for d in altnames if d.strip()]

    elif cert_type == "mtls":
        info["CN"] = input("Enter user ID / device name: ").strip()

    elif cert_type == "code":
        info["O"] = input("Legal organization name (publisher): ").strip()
        info["CN"] = input("Common Name (e.g., developer or org display name): ").strip()

        sw_name = input("Software/product name (optional): ").strip()
        if sw_name: 
            info["product"] = sw_name

    return info


def generate_csr(path_to_key, user_info):
    try:    
        with open(path_to_key, "rb") as private_key_file:
            key = load_pem_private_key(private_key_file.read(), password=None) # modify code to securely ask for key password
    except FileNotFoundError as e:
        print(f"[ERROR] File not found: {e}")
    except ValueError as e:
        print(f"[ERROR] Invalid key format or password required: {e}")
    except Exception as e:
        print(f"[ERROR] Unexpected error: {e}")

    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, user_info["C"]),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, user_info.get("O", "CryptoLabs")),
        x509.NameAttribute(NameOID.COMMON_NAME, user_info["CN"])
    ])

    san_list = []
    if "SAN" in user_info:
        san_list.extend([x509.DNSName(d) for d in user_info["SAN"]])

    csr_builder = x509.CertificateSigningRequestBuilder().subject_name(subject)

    if san_list:
        csr_builder = csr_builder.add_extension(
            x509.SubjectAlternativeName(san_list),
            critical=False
        )
    
    csr = csr_builder.sign(key, hashes.SHA256())
    csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode()

    return csr_pem


def request_crt(ca, csr_pem):
    payload = {
        "ca": ca,
        "csr": csr_pem
    }

    full_certificate_raw = invoke_function("serverless_ca_api_lambda", payload)
    try:
        parsed = json.loads(full_certificate_raw)
    except:
        print("[ERROR] Invalid JSON returned from Lambda")
        print(full_certificate_raw)
        return None
    
    if parsed.get("statusCode") != 200:
        print("[ERROR] Server returned an error:")
        print(parsed)
        return None
    
    serverless_ca_api_lambda_response_body = json.loads(parsed["body"])
    return serverless_ca_api_lambda_response_body["certificate"]

def write_certificate_to_file(cert_pem, filename="certificate.crt"):
    with open(filename, "w") as cert_file:
        cert_file.write(cert_pem)

    print(f"[OK] Certificate saved to {filename}")


def verify_crt(args):
    with open(args.crt, "rb") as crt_file:
        crt = x509.load_pem_x509_certificate(crt_file.read())

    payload = {
        "action": "get_status",
        "serial": str(crt.serial_number)
    }
    certificate_status_request = invoke_function("certificates_db_operations", payload)

    print(f"[OK] Certificate with serial {crt.serial_number} has a status of: {json.loads(certificate_status_request)['status']}")


def renew_crt(args):
    with open(args.crt, "rb") as crt_file:
        crt = x509.load_pem_x509_certificate(crt_file.read())

    info = {
        "C": crt.subject.get_attributes_for_oid(NameOID.COUNTRY_NAME)[0].value,
        "CN": crt.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value,
        "O": crt.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[0].value
    }

    try:
        san_ext = crt.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        san_list = san_ext.value.get_values_for_type(x509.DNSName)
        info["SAN"] = san_list

    except x509.ExtensionNotFound:
        pass

    issuing_ca = crt.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value.lower()

    if "web" in issuing_ca:
        ca = "web"
    elif "client" in issuing_ca:
        ca = "mtls"
    elif "code" in issuing_ca:
        ca = "code"
    else:
        print("[ERROR] unknown issuer")
        return

    csr_pem = generate_csr(args.key, info)
    crt_pem = request_crt(f"{ca}_ca", csr_pem)

    if crt_pem:
        write_certificate_to_file(crt_pem, args.output)

def request_certificate(args):
    user_info = extract_user_info(args.certificate_type)
    csr_pem = generate_csr(args.key, user_info) 
    crt_pem = request_crt(f"{args.certificate_type}_ca", csr_pem)

    if crt_pem:
        write_certificate_to_file(crt_pem, args.output)


def main():
    parser = ArgumentParser(
        description="Script to generate a csr and request a certificate to a serverless CA"
    )
    subparser = parser.add_subparsers(
        dest="command", help="action to perform"
    )


    parser_request = subparser.add_parser("request-certificate", help="request a new certificate")
    parser_request.add_argument("-k", "--key", 
                        required=True,
                        help="RSA private key"
    )

    parser_request.add_argument("-ct", "--certificate-type", 
                        choices=["web", "mtls", "code"],
                        required=True,
                        help="type of x509 certificate"
    )

    parser_request.add_argument("-out", "--output", 
                        required=True,
                        help="output path of certificate"
    )
    parser_request.set_defaults(func=request_certificate)


    parser_verify = subparser.add_parser("verify-certificate", help="verify certificate status")
    parser_verify.add_argument("-c", "--crt", 
                        required=True,
                        help="path to certificate"
    )
    parser_verify.set_defaults(func=verify_crt)


    parser_renew = subparser.add_parser("renew-certificate", help="renew a certificate")
    parser_renew.add_argument("-c", "--crt", 
                        required=True,
                        help="path to certificate"
    )
    parser_renew.add_argument("-k", "--key", 
                        required=True,
                        help="private key"
    )
    parser_renew.add_argument("-out", "--output", 
                        required=True,
                        help="output path of certificate"
    )
    parser_renew.set_defaults(func=renew_crt)

    args = parser.parse_args()

    if hasattr(args, "func"):
        args.func(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()