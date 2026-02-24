provider "aws" {
    region = var.aws_region
    profile = var.profile
}

locals {
    root = {
        ca_cert = file("${path.module}/../ca/config/root_ca/crt.json")
    }

    web = {
        key_alias_file = file("${path.module}/../ca/config/web_ca/key_alias.json")
        distinguished_name_file = file("${path.module}/../ca/config/web_ca/distinguished_name.json")
        profile_file = file("${path.module}/../ca/config/web_ca/profile.json")
        ca_cert = file("${path.module}/../ca/config/web_ca/crt.json")
    }

    mtls = {
        key_alias_file = file("${path.module}/../ca/config/mtls_ca/key_alias.json")  
        distinguished_name_file = file("${path.module}/../ca/config/mtls_ca/distinguished_name.json")
        profile_file = file("${path.module}/../ca/config/mtls_ca/profile.json")
        ca_cert = file("${path.module}/../ca/config/mtls_ca/crt.json")
    }

    code = {
        key_alias_file = file("${path.module}/../ca/config/code_ca/key_alias.json")
        distinguished_name_file = file("${path.module}/../ca/config/code_ca/distinguished_name.json")
        profile_file = file("${path.module}/../ca/config/code_ca/profile.json")
        ca_cert = file("${path.module}/../ca/config/code_ca/crt.json")
    }
    
}


resource "aws_ssm_parameter" "root_ca_certificate" {
    name = "/ca/config/root_ca/crt"
    type = "String"
    value = local.root.ca_cert
}


resource "aws_ssm_parameter" "web_ca_key_alias" {
    name = "/ca/config/web_ca/key_alias"
    type = "String"
    value = local.web.key_alias_file
}

resource "aws_ssm_parameter" "web_ca_dn" {
    name = "/ca/config/web_ca/distinguished_name"
    type = "String"
    value = local.web.distinguished_name_file
}

resource "aws_ssm_parameter" "web_ca_profile" {
    name = "/ca/config/web_ca/profile"
    type = "String"
    value = local.web.profile_file
}

resource "aws_ssm_parameter" "web_ca_cert" {
    name = "/ca/config/web_ca/crt"
    type = "String"
    value = local.web.ca_cert
}


resource "aws_ssm_parameter" "code_ca_key_alias" {
    name = "/ca/config/code_ca/key_alias"
    type = "String"
    value = local.code.key_alias_file
}

resource "aws_ssm_parameter" "code_ca_dn" {
    name = "/ca/config/code_ca/distinguished_name"
    type = "String"
    value = local.code.distinguished_name_file
}

resource "aws_ssm_parameter" "code_ca_profile" {
    name = "/ca/config/code_ca/profile"
    type = "String"
    value = local.code.profile_file
}

resource "aws_ssm_parameter" "code_ca_cert" {
    name = "/ca/config/code_ca/crt"
    type = "String"
    value = local.code.ca_cert
}


resource "aws_ssm_parameter" "mtls_ca_key_alias" {
    name = "/ca/config/mtls_ca/key_alias"
    type = "String"
    value = local.mtls.key_alias_file
}

resource "aws_ssm_parameter" "mtls_ca_dn" {
    name = "/ca/config/mtls_ca/distinguished_name"
    type = "String"
    value = local.mtls.distinguished_name_file
}

resource "aws_ssm_parameter" "mtls_ca_profile" {
    name = "/ca/config/mtls_ca/profile"
    type = "String"
    value = local.mtls.profile_file
}

resource "aws_ssm_parameter" "mtls_ca_cert" {
    name = "/ca/config/mtls_ca/crt"
    type = "String"
    value = local.mtls.ca_cert
}



# ROLE ====================

data "aws_caller_identity" "resource-id" {}

data "aws_iam_policy_document" "execution-policy-document" {
    statement {
        effect = "Allow"

        principals {
            type = "Service"
            identifiers = [ "lambda.amazonaws.com" ]
        }

        actions = [ "sts:AssumeRole" ]
    }
}

data "aws_iam_policy_document" "ssm-parameter-access-policy-document" {
    statement {
        effect = "Allow"

        actions = [ 
            "ssm:GetParameter",
            "ssm:GetParametersByPath"
        ]

        resources = [ 
            "arn:aws:ssm:${var.aws_region}:${data.aws_caller_identity.resource-id.account_id}:parameter/ca/config/*" 
        ]
    }
}

data "aws_iam_policy_document" "execute-load_config_api_lambda-policy-document" {
    statement {
        effect = "Allow"

        actions = [ 
            "lambda:InvokeFunction"
        ]

        resources = [ 
            "arn:aws:lambda:${var.aws_region}:${data.aws_caller_identity.resource-id.account_id}:function:load_config_api_lambda" 
        ] # define a variable with lambda names
    }
}

data "aws_iam_policy_document" "execute-certificates_db_operations_lambda-policy-document" {
    statement {
        effect = "Allow"

        actions = [ 
            "lambda:InvokeFunction"
        ]

        resources = [ 
            "arn:aws:lambda:${var.aws_region}:${data.aws_caller_identity.resource-id.account_id}:function:certificates_db_operations" # remove _lambda from names 
        ] # define a variable with lambda names
    }
}

data "aws_iam_policy_document" "kms-signer-operations-policy-document" {
    statement {
        effect = "Allow"

        actions = [ 
            "kms:DescribeKey",
            "kms:Sign"
        ]

        resources = [ 
            "arn:aws:kms:${var.aws_region}:${data.aws_caller_identity.resource-id.account_id}:key/8784cc2b-e851-4183-86b4-b22f8d46f85b", # change this
            "arn:aws:kms:${var.aws_region}:${data.aws_caller_identity.resource-id.account_id}:key/093b022e-4747-4c6a-8087-eaae09b31e50",
            "arn:aws:kms:${var.aws_region}:${data.aws_caller_identity.resource-id.account_id}:key/a8a313d8-1378-4839-b7ae-fb52e05710b6"
        ]
    }
}

data "aws_iam_policy_document" "certificates_db_operations-document" {
    statement {
        effect = "Allow"

        actions = [ 
            "dynamodb:PutItem",
            "dynamodb:UpdateItem",
            "dynamodb:GetItem",
        ]

        resources = [ 
            "arn:aws:dynamodb:${var.aws_region}:${data.aws_caller_identity.resource-id.account_id}:table/serverless_ca_issued_certificates" 
        ]
    }
}

resource "aws_iam_policy" "execute-load_config_api_lambda-policy" {
    name = "execute-load_config_api_lambda-policy"
    description = "execute-load_config_api_lambda-policy"
    policy = data.aws_iam_policy_document.execute-load_config_api_lambda-policy-document.json
}

resource "aws_iam_policy" "execute-certificates_db_operations_lambda-policy" {
    name = "execute-certificates_db_operations_lambda-policy"
    description = "execute-certificates_db_operations_lambda-policy"
    policy = data.aws_iam_policy_document.execute-certificates_db_operations_lambda-policy-document.json
}

resource "aws_iam_policy" "kms-signer-operations-policy" {
    name = "kms-signer-operations-policy"
    description = "kms-signer-operations-policy"
    policy = data.aws_iam_policy_document.kms-signer-operations-policy-document.json
}

resource "aws_iam_policy" "ssm-parameter-access-policy" {
    name = "ssm-parameter-access-policy"
    description = "ssm-parameter-access-policy"
    policy = data.aws_iam_policy_document.ssm-parameter-access-policy-document.json
}

resource "aws_iam_policy" "certificates_db_operations-policy" {
    name = "certificates_db_operations-policy"
    description = "certificates_db_operations-policy"
    policy = data.aws_iam_policy_document.certificates_db_operations-document.json
}

resource "aws_iam_role" "load-config-api-role" {
    name = "load-config-api_role"
    assume_role_policy = data.aws_iam_policy_document.execution-policy-document.json
}

resource "aws_iam_role" "certificates_db_operations-role" {
    name = "certificates_db_operations-policy"
    assume_role_policy = data.aws_iam_policy_document.execution-policy-document.json
}

resource "aws_iam_role_policy_attachment" "certificates_db_operation-policy-attachment" {
    role = aws_iam_role.certificates_db_operations-role.name
    policy_arn = aws_iam_policy.certificates_db_operations-policy.arn
}

resource "aws_iam_role_policy_attachment" "load-config-api-policy-attachment" {
    role = aws_iam_role.load-config-api-role.name
    policy_arn = aws_iam_policy.ssm-parameter-access-policy.arn
}

resource "aws_iam_role" "ca-api-role" {
    name = "ca-api-role"
    assume_role_policy = data.aws_iam_policy_document.execution-policy-document.json
}

resource "aws_iam_role_policy_attachment" "kms-signer-operations-policy-attachment" { # change these names TERRIBLE NAMES
    role = aws_iam_role.ca-api-role.name
    policy_arn = aws_iam_policy.execute-load_config_api_lambda-policy.arn
}

resource "aws_iam_role_policy_attachment" "serverless-api-policy-attachment" { # change these names
    role = aws_iam_role.ca-api-role.name
    policy_arn = aws_iam_policy.kms-signer-operations-policy.arn
}

resource "aws_iam_role_policy_attachment" "execute-certificates_db_operations_lambda-policy-attachment" { # change these names
    role = aws_iam_role.ca-api-role.name
    policy_arn = aws_iam_policy.execute-certificates_db_operations_lambda-policy.arn
}

# ROLE ====================

# ZIP FILES ===============

data "archive_file" "serverless_load_config_api_code" {
    type = "zip"
    source_file = "${path.module}/../serverless_functions/serverless_load_config/load_config_api.py"
    output_path = "${path.module}/../serverless_functions/load_config_api_lambda.zip"
}

data "archive_file" "serverless_ca_api_code" {
    type = "zip"
    source_file = "${path.module}/../serverless_functions/serverless_ca/serverless_ca.py"
    output_path = "${path.module}/../serverless_functions/serverless_ca.zip"
}

data "archive_file" "certificates_db_operations_code" {
    type = "zip"
    source_file = "${path.module}/../serverless_functions/certificates_db_operations/certificates_db_operations_lambda.py"
    output_path = "${path.module}/../serverless_functions/certificates_db_operations_lambda.zip"
}

data "archive_file" "external_dependencies_layer_zip" {
    type = "zip"
    source_dir = "${path.module}/../layers/external_dependencies/requirements"
    output_path = "${path.module}/../layers/external_dependencies.zip"
}

data "archive_file" "datetime_layer_zip" {
    type = "zip"
    source_dir = "${path.module}/../layers/datetime"
    output_path = "${path.module}/../layers/datetime.zip"
}

data "archive_file" "kms_signer_layer_zip" {
    type = "zip"
    source_dir = "${path.module}/../layers/kms_signer"
    output_path = "${path.module}/../layers/kms_signer.zip"
}

# ZIP FILES ===============

# LAYERS =====

resource "aws_lambda_layer_version" "external_dependencies_layer" {
    filename = "${path.module}/../layers/external_dependencies.zip"
    layer_name = "external_dependencies_layer"
    description = "lambda layer that contains external dependencies (e.g. Cryptography, boto3, etc)"

    compatible_runtimes = [ "python3.14" ]
    compatible_architectures = [ "x86_64" ]
}

resource "aws_lambda_layer_version" "datetime_layer" {
    filename = "${path.module}/../layers/datetime.zip"
    layer_name = "datetime_layer"
    description = "contains DateTimeEncoder class code"

    compatible_runtimes = [ "python3.14" ]
    compatible_architectures = [ "x86_64" ]
}

resource "aws_lambda_layer_version" "kms_signer_layer" {
    filename = "${path.module}/../layers/kms_signer.zip"
    layer_name = "kms_signer_layer"
    description = "contains custom aws kms signer code for CAs"

    compatible_runtimes = [ "python3.14" ]
    compatible_architectures = [ "x86_64" ]
}

# LAMBDA =======

resource "aws_lambda_function" "load_config_api_lambda" {
    filename = data.archive_file.serverless_load_config_api_code.output_path
    function_name = "load_config_api_lambda"
    role = aws_iam_role.load-config-api-role.arn # CHANGE THIS TO THE CORRESPONDING NAME
    handler = "load_config_api.handler"
    source_code_hash = data.archive_file.serverless_load_config_api_code.output_base64sha256
    runtime = "python3.14"

    layers = [ 
        aws_lambda_layer_version.external_dependencies_layer.arn, 
        aws_lambda_layer_version.datetime_layer.arn 
        ]

    tags = {
        Environment = "Prod" # CHANGE TAGS TO SMTH PRO
        Application = "Example" 
    }
}

resource "aws_lambda_function" "serverless_ca_api_lambda" {
    filename = data.archive_file.serverless_ca_api_code.output_path
    function_name = "serverless_ca_api_lambda"
    role = aws_iam_role.ca-api-role.arn # CHANGE THIS TO THE CORRESPONDING NAME
    handler = "serverless_ca.handler"
    source_code_hash = data.archive_file.serverless_ca_api_code.output_base64sha256 # CHANGE NAME TO SERVERLESS_CA_CODE, REMOVE 'API'
    runtime = "python3.14"
    timeout = 15

    layers = [ 
        aws_lambda_layer_version.external_dependencies_layer.arn, 
        aws_lambda_layer_version.datetime_layer.arn,
        aws_lambda_layer_version.kms_signer_layer.arn
        ]

    tags = {
        Environment = "articmonkeys" # CHANGE TAGS TO SMTH PRO
        Application = "theneighbourhood" 
    }
}

resource "aws_lambda_function" "certificates_db_operations" {
    filename = data.archive_file.certificates_db_operations_code.output_path
    function_name = "certificates_db_operations"
    role = aws_iam_role.certificates_db_operations-role.arn # CHANGE THIS TO THE CORRESPONDING NAME
    handler = "certificates_db_operations_lambda.handler"
    source_code_hash = data.archive_file.certificates_db_operations_code.output_base64sha256 # CHANGE NAME TO SERVERLESS_CA_CODE, REMOVE 'API'
    runtime = "python3.14"
    timeout = 15

    layers = [ 
        aws_lambda_layer_version.external_dependencies_layer.arn, 
        ]

    tags = {
        Environment = "wow" # CHANGE TAGS TO SMTH PRO
        Application = "crypto2" 
    }
}

resource "aws_dynamodb_table" "certificates_db" {
    name = "serverless_ca_issued_certificates"
    billing_mode = "PROVISIONED"
    read_capacity = 5
    write_capacity = 5
    hash_key = "certificate_serial_number"
    
    attribute {
        name = "certificate_serial_number"
        type = "S"
    }

    ttl {
        attribute_name = "expires_at"
        enabled = true
    }
} 