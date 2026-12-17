# kmstool-instance-cli Guide

[中文](README_zh.md)

`kmstool-instance-cli` is a command-line tool for accessing Alibaba Cloud KMS from Alibaba Cloud ECS instances with vTPM-based remote attestation.

## Features

- **genkey**: calls the KMS GenerateDataKey API with ECS remote attestation to generate a data key.
- **decrypt**: calls the KMS Decrypt API with ECS remote attestation to decrypt KMS ciphertext.
- **encrypt**: calls the KMS Encrypt API to encrypt plaintext, without ECS remote attestation.

## Prerequisites

1. The ECS instance is a trusted instance with vTPM enabled.
2. A KMS instance is created, and its dedicated gateway Endpoint and instance CA certificate are obtained (view the Endpoint and download the instance CA certificate on the instance details page in the [KMS console](https://yundun.console.aliyun.com/?p=kms)).
3. If ECS remote attestation is used, configure the KMS permission policy for the RAM role first.

## Important Notes

- `genkey` and `decrypt` use the KMS Recipient mechanism and vTPM Quote attestation, so the ciphertext returned by KMS can only be decrypted on ECS instances with valid attestation.
- The tool connects directly to the KMS gateway to access KMS services.
- **Credentials supplied as command-line flags may be visible in shell history or process listings. Prefer short-lived STS credentials from a RAM role, and pass sensitive parameters via environment variables**

  - `ALIBABA_CLOUD_ACCESS_KEY_ID`: corresponds to `--access-key-id`
  - `ALIBABA_CLOUD_ACCESS_KEY_SECRET`: corresponds to `--access-key-secret`
  - `ALIBABA_CLOUD_SECURITY_TOKEN`: corresponds to `--security-token`
  - `KMSTOOL_PLAINTEXT`: corresponds to `--plaintext` (encrypt)
  - `KMSTOOL_CIPHERTEXT`: corresponds to `--ciphertext` (decrypt)

## Usage

### 1. genkey - Generate a Data Key

```bash
export ALIBABA_CLOUD_ACCESS_KEY_ID='<access-key-id>'
export ALIBABA_CLOUD_ACCESS_KEY_SECRET='<access-key-secret>'
export ALIBABA_CLOUD_SECURITY_TOKEN='<security-token>'  # required when using STS credentials
kmstool-instance-cli genkey \
  --endpoint <kms-endpoint> \
  --key-id <kms-key-id> \
  [--key-spec <AES_256|AES_128>] \
  [--encryption-context <json>] \
  [--no-recipient] \
  [--ca-cert <ca-cert-path>] \
  [--http-timeout <duration>]
```

**Required parameters**:

- `ALIBABA_CLOUD_ACCESS_KEY_ID`: AccessKey ID. Corresponds to the `--access-key-id` flag.
- `ALIBABA_CLOUD_ACCESS_KEY_SECRET`: AccessKey Secret. Corresponds to the `--access-key-secret` flag.
- `--endpoint`: KMS dedicated endpoint without the `https://` prefix, such as `kst-xxx.cryptoservice.kms.aliyuncs.com`.
- `--key-id`: KMS master key ID, such as `key-xxxx`.

**Optional parameters**:

- `ALIBABA_CLOUD_SECURITY_TOKEN`: temporary security token, required when using STS credentials obtained through a RAM Role. Corresponds to the `--security-token` flag.
- `--key-spec`: data key spec. Supported values are `AES_256` and `AES_128`. Default: `AES_256`.
- `--encryption-context`: encryption context as JSON string (e.g., `'{"key":"value"}'`). (optional)
- `--no-recipient`: disable the Recipient/attestation mechanism. Only use this for testing without attestation. (optional)
- `--ca-cert`: Path to the CA certificate file. Required when accessing a KMS dedicated endpoint.
- `--http-timeout`: HTTP request timeout (e.g., `30s`, `1m`). (optional)

**Output**:

```json
{"ciphertext":"<base64-encoded-encrypted-data-key>","plaintext":"<base64-encoded-plaintext-data-key>"}
```

**Example**:

```bash
# Run the following command on an ECS instance to obtain a DEK from KMS via vTPM remote attestation
export ALIBABA_CLOUD_ACCESS_KEY_ID='<your-ak>'
export ALIBABA_CLOUD_ACCESS_KEY_SECRET='<your-sk>'
export ALIBABA_CLOUD_SECURITY_TOKEN='<your-security-token>'
kmstool-instance-cli genkey \
  --endpoint kst-xxx.cryptoservice.kms.aliyuncs.com \
  --key-id key-************** \
  --ca-cert /path/to/PrivateKmsCA.pem \
  --key-spec AES_256
```

**Note**: `genkey` uses the Recipient attestation flow by default.

### 2. decrypt - Decrypt Ciphertext

```bash
export ALIBABA_CLOUD_ACCESS_KEY_ID='<access-key-id>'
export ALIBABA_CLOUD_ACCESS_KEY_SECRET='<access-key-secret>'
export ALIBABA_CLOUD_SECURITY_TOKEN='<security-token>'  # required when using STS credentials
export KMSTOOL_CIPHERTEXT='<base64-ciphertext>'
kmstool-instance-cli decrypt \
  --endpoint <kms-endpoint> \
  [--encryption-context <json>] \
  [--no-recipient] \
  [--ca-cert <ca-cert-path>] \
  [--http-timeout <duration>]
```

**Required parameters**:

- `ALIBABA_CLOUD_ACCESS_KEY_ID`: AccessKey ID. Corresponds to the `--access-key-id` flag.
- `ALIBABA_CLOUD_ACCESS_KEY_SECRET`: AccessKey Secret. Corresponds to the `--access-key-secret` flag.
- `KMSTOOL_CIPHERTEXT`: Base64-encoded KMS ciphertext. Corresponds to the `--ciphertext` flag.
- `--endpoint`: KMS dedicated endpoint without the `https://` prefix, such as `kst-xxx.cryptoservice.kms.aliyuncs.com`.

**Optional parameters**:

- `ALIBABA_CLOUD_SECURITY_TOKEN`: temporary security token, required when using STS credentials obtained through a RAM Role. Corresponds to the `--security-token` flag.
- `--encryption-context`: encryption context as JSON string (e.g., `'{"key":"value"}'`). (optional)
- `--no-recipient`: disable the Recipient/attestation mechanism. Only use this for testing without attestation. (optional)
- `--ca-cert`: Path to the CA certificate file. Required when accessing a KMS dedicated endpoint.
- `--http-timeout`: HTTP request timeout (e.g., `30s`, `1m`). (optional)

**Output**:

```json
{"plaintext":"<base64-encoded-plaintext>"}
```

**Example**:

```bash
export ALIBABA_CLOUD_ACCESS_KEY_ID='<your-ak>'
export ALIBABA_CLOUD_ACCESS_KEY_SECRET='<your-sk>'
export ALIBABA_CLOUD_SECURITY_TOKEN='<your-security-token>'
export KMSTOOL_CIPHERTEXT='<your-kms-ciphertext>'
kmstool-instance-cli decrypt \
  --endpoint kst-xxx.cryptoservice.kms.aliyuncs.com \
  --ca-cert /path/to/PrivateKmsCA.pem
```

### 3. encrypt - Encrypt Plaintext

```bash
export ALIBABA_CLOUD_ACCESS_KEY_ID='<access-key-id>'
export ALIBABA_CLOUD_ACCESS_KEY_SECRET='<access-key-secret>'
export ALIBABA_CLOUD_SECURITY_TOKEN='<security-token>'  # required when using STS credentials
export KMSTOOL_PLAINTEXT='<base64-plaintext>'
kmstool-instance-cli encrypt \
  --endpoint <kms-endpoint> \
  --key-id <kms-key-id> \
  [--encryption-context <json>] \
  [--ca-cert <ca-cert-path>] \
  [--http-timeout <duration>]
```

**Required parameters**:

- `ALIBABA_CLOUD_ACCESS_KEY_ID`: AccessKey ID. Corresponds to the `--access-key-id` flag.
- `ALIBABA_CLOUD_ACCESS_KEY_SECRET`: AccessKey Secret. Corresponds to the `--access-key-secret` flag.
- `KMSTOOL_PLAINTEXT`: Base64-encoded plaintext. Corresponds to the `--plaintext` flag.
- `--endpoint`: KMS dedicated endpoint without the `https://` prefix, such as `kst-xxx.cryptoservice.kms.aliyuncs.com`.
- `--key-id`: KMS master key ID, such as `key-xxxx`.

**Optional parameters**:

- `ALIBABA_CLOUD_SECURITY_TOKEN`: temporary security token, required when using STS credentials obtained through a RAM Role. Corresponds to the `--security-token` flag.
- `--encryption-context`: encryption context as JSON string (e.g., `'{"key":"value"}'`). (optional)
- `--ca-cert`: Path to the CA certificate file. Required when accessing a KMS dedicated endpoint.
- `--http-timeout`: HTTP request timeout (e.g., `30s`, `1m`). (optional)

**Output**:

```json
{"ciphertext":"<base64-encoded-ciphertext>"}
```

**Example**:

```bash
export ALIBABA_CLOUD_ACCESS_KEY_ID='<your-ak>'
export ALIBABA_CLOUD_ACCESS_KEY_SECRET='<your-sk>'
export ALIBABA_CLOUD_SECURITY_TOKEN='<your-security-token>'
export KMSTOOL_PLAINTEXT=SGVsbG8gV29ybGQ=
kmstool-instance-cli encrypt \
  --endpoint kst-xxx.cryptoservice.kms.aliyuncs.com \
  --key-id key-************** \
  --ca-cert /path/to/PrivateKmsCA.pem
```

**Note**:

- `encrypt` is a regular KMS Encrypt call and does not use ECS remote attestation.
- The encrypted ciphertext can be stored on the instance or in external storage. Remote attestation happens later when `decrypt` is invoked on the ECS instance.


## Calling from Code

The examples below use Go to execute `kmstool-instance-cli` and parse the `ciphertext` and `plaintext` fields from its JSON output. Sensitive parameters are passed through `cmd.Env` so they never appear in the child process argument list; `cmd.Env` must include `os.Environ()` to inherit the parent environment. Other languages can call the CLI in the same way and parse the output to get the result.

### Generate a Data Key

```go
func callKMSGenerateDataKey(akId, akSecret, token, endpoint, keyId string) (plaintext, ciphertext string) {
    cmd := exec.Command("/usr/bin/kmstool-instance-cli",
        "genkey",
        "--endpoint", endpoint,
        "--key-id", keyId,
        "--ca-cert", "/path/to/PrivateKmsCA.pem",
    )
    cmd.Env = append(os.Environ(),
        "ALIBABA_CLOUD_ACCESS_KEY_ID="+akId,
        "ALIBABA_CLOUD_ACCESS_KEY_SECRET="+akSecret,
        "ALIBABA_CLOUD_SECURITY_TOKEN="+token,
    )

    output, err := cmd.Output()
    if err != nil {
        log.Fatal(err)
    }

    var result struct {
        Ciphertext string `json:"ciphertext"`
        Plaintext  string `json:"plaintext"`
    }
    if err := json.Unmarshal(output, &result); err != nil {
        log.Fatal(err)
    }

    return result.Plaintext, result.Ciphertext
}
```

### Decrypt Data

```go
func callKMSDecrypt(akId, akSecret, token, endpoint, ciphertext string) string {
    cmd := exec.Command("/usr/bin/kmstool-instance-cli",
        "decrypt",
        "--endpoint", endpoint,
        "--ca-cert", "/path/to/PrivateKmsCA.pem",
    )
    cmd.Env = append(os.Environ(),
        "ALIBABA_CLOUD_ACCESS_KEY_ID="+akId,
        "ALIBABA_CLOUD_ACCESS_KEY_SECRET="+akSecret,
        "ALIBABA_CLOUD_SECURITY_TOKEN="+token,
        "KMSTOOL_CIPHERTEXT="+ciphertext,
    )

    output, err := cmd.Output()
    if err != nil {
        log.Fatal(err)
    }

    var result struct {
        Plaintext string `json:"plaintext"`
    }
    if err := json.Unmarshal(output, &result); err != nil {
        log.Fatal(err)
    }

    return result.Plaintext
}
```

