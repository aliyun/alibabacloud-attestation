# kmstool-instance-cli 使用说明

[English](README.md)

`kmstool-instance-cli` 是在阿里云 ECS 实例上，基于 vTPM 远程证明机制访问 KMS 服务的命令行工具。

## 功能

- **genkey**：基于 ECS 远程证明机制，调用 KMS GenerateDataKey API 生成数据密钥
- **decrypt**：基于 ECS 远程证明机制，调用 KMS Decrypt API 解密 KMS 密文
- **encrypt**：调用 KMS Encrypt API 加密明文数据，不使用 ECS 远程证明机制

## 使用前提

1. ECS 实例为启用了 vTPM 的 可信实例。
2. 已创建 KMS 实例，并获取专属网关 Endpoint 与实例 CA 证书（可在[密钥管理服务控制台](https://yundun.console.aliyun.com/?p=kms)的实例详情页查看 Endpoint、下载实例 CA 证书）。
3. 若使用 ECS 远程证明机制，需要先为使用的 RAM 角色配置 KMS 权限策略。

## 重要说明

- `genkey` 和 `decrypt` 使用 KMS Recipient 机制，通过 vTPM Quote 远程证明，确保 KMS 返回的密文只能在具有有效证明的 ECS 实例上解密
- 当前工具直接连接 KMS 专属网关访问 KMS 服务
- 通过命令行参数传入的凭据可能出现在 Shell 历史或进程列表中，**请优先使用 RAM Role 获取的短期 STS 凭据，并通过以下环境变量传入敏感参数**
  - `ALIBABA_CLOUD_ACCESS_KEY_ID`：对应 `--access-key-id`
  - `ALIBABA_CLOUD_ACCESS_KEY_SECRET`：对应 `--access-key-secret`
  - `ALIBABA_CLOUD_SECURITY_TOKEN`：对应 `--security-token`
  - `KMSTOOL_PLAINTEXT`：对应 `--plaintext`（encrypt）
  - `KMSTOOL_CIPHERTEXT`：对应 `--ciphertext`（decrypt）

## 使用方法

### 1. genkey - 生成数据密钥

```bash
export ALIBABA_CLOUD_ACCESS_KEY_ID='<access-key-id>'
export ALIBABA_CLOUD_ACCESS_KEY_SECRET='<access-key-secret>'
export ALIBABA_CLOUD_SECURITY_TOKEN='<security-token>'  # 使用 STS 凭据时需要
kmstool-instance-cli genkey \
  --endpoint <kms-endpoint> \
  --key-id <kms-key-id> \
  [--key-spec <AES_256|AES_128>] \
  [--encryption-context <json>] \
  [--no-recipient] \
  [--ca-cert <ca-cert-path>] \
  [--http-timeout <duration>]
```

**必需参数**：

- `ALIBABA_CLOUD_ACCESS_KEY_ID`：访问密钥 ID（AK），对应命令行参数 `--access-key-id`
- `ALIBABA_CLOUD_ACCESS_KEY_SECRET`：访问密钥 Secret（SK），对应命令行参数 `--access-key-secret`
- `--endpoint`：KMS 专属网关地址，不含 `https://` 前缀，如 `kst-xxx.cryptoservice.kms.aliyuncs.com`
- `--key-id`：KMS 主密钥 ID，格式如 `key-xxxx`

**可选参数**：

- `ALIBABA_CLOUD_SECURITY_TOKEN`：临时安全令牌，使用 RAM Role 获取 STS 凭据时需要，对应命令行参数 `--security-token`
- `--key-spec`：数据密钥规格，支持 `AES_256` 和 `AES_128`，默认 `AES_256`
- `--encryption-context`：加密上下文，JSON 格式字符串（如 `'{"key":"value"}'`）（可选）
- `--no-recipient`：禁用 Recipient/远程证明机制，仅在无需证明的测试场景使用（可选）
- `--ca-cert`：CA 证书文件路径，访问 KMS 专属网关时需要
- `--http-timeout`：HTTP 请求超时时间（如 `30s`、`1m`）（可选）

**输出**：

```json
{"ciphertext":"<base64-encoded-encrypted-data-key>","plaintext":"<base64-encoded-plaintext-data-key>"}
```

**示例**：

```bash
# 在 ECS 实例上运行下面的命令，通过 vTPM 远程证明向 KMS 获取 DEK
export ALIBABA_CLOUD_ACCESS_KEY_ID='<your-ak>'
export ALIBABA_CLOUD_ACCESS_KEY_SECRET='<your-sk>'
export ALIBABA_CLOUD_SECURITY_TOKEN='<your-security-token>'
kmstool-instance-cli genkey \
  --endpoint kst-xxx.cryptoservice.kms.aliyuncs.com \
  --key-id key-************** \
  --ca-cert /path/to/PrivateKmsCA.pem \
  --key-spec AES_256
```

**注意**：`genkey` 默认使用 Recipient 机制进行远程证明。

### 2. decrypt - 解密密文

```bash
export ALIBABA_CLOUD_ACCESS_KEY_ID='<access-key-id>'
export ALIBABA_CLOUD_ACCESS_KEY_SECRET='<access-key-secret>'
export ALIBABA_CLOUD_SECURITY_TOKEN='<security-token>'  # 使用 STS 凭据时需要
export KMSTOOL_CIPHERTEXT='<base64-ciphertext>'
kmstool-instance-cli decrypt \
  --endpoint <kms-endpoint> \
  [--encryption-context <json>] \
  [--no-recipient] \
  [--ca-cert <ca-cert-path>] \
  [--http-timeout <duration>]
```

**必需参数**：

- `ALIBABA_CLOUD_ACCESS_KEY_ID`：访问密钥 ID，对应命令行参数 `--access-key-id`
- `ALIBABA_CLOUD_ACCESS_KEY_SECRET`：访问密钥 Secret，对应命令行参数 `--access-key-secret`
- `KMSTOOL_CIPHERTEXT`：Base64 编码的 KMS 密文，对应命令行参数 `--ciphertext`
- `--endpoint`：KMS 专属网关地址，不含 `https://` 前缀，如 `kst-xxx.cryptoservice.kms.aliyuncs.com`

**可选参数**：

- `ALIBABA_CLOUD_SECURITY_TOKEN`：临时安全令牌，使用 RAM Role 获取 STS 凭据时需要，对应命令行参数 `--security-token`
- `--encryption-context`：加密上下文，JSON 格式字符串（如 `'{"key":"value"}'`）（可选）
- `--no-recipient`：禁用 Recipient/远程证明机制，仅在无需证明的测试场景使用（可选）
- `--ca-cert`：CA 证书文件路径，访问 KMS 专属网关时需要
- `--http-timeout`：HTTP 请求超时时间（如 `30s`、`1m`）（可选）

**输出**：

```json
{"plaintext":"<base64-encoded-plaintext>"}
```

**示例**：

```bash
export ALIBABA_CLOUD_ACCESS_KEY_ID='<your-ak>'
export ALIBABA_CLOUD_ACCESS_KEY_SECRET='<your-sk>'
export ALIBABA_CLOUD_SECURITY_TOKEN='<your-security-token>'
export KMSTOOL_CIPHERTEXT='<your-kms-ciphertext>'
kmstool-instance-cli decrypt \
  --endpoint kst-xxx.cryptoservice.kms.aliyuncs.com \
  --ca-cert /path/to/PrivateKmsCA.pem
```

### 3. encrypt - 加密明文

```bash
export ALIBABA_CLOUD_ACCESS_KEY_ID='<access-key-id>'
export ALIBABA_CLOUD_ACCESS_KEY_SECRET='<access-key-secret>'
export ALIBABA_CLOUD_SECURITY_TOKEN='<security-token>'  # 使用 STS 凭据时需要
export KMSTOOL_PLAINTEXT='<base64-plaintext>'
kmstool-instance-cli encrypt \
  --endpoint <kms-endpoint> \
  --key-id <kms-key-id> \
  [--encryption-context <json>] \
  [--ca-cert <ca-cert-path>] \
  [--http-timeout <duration>]
```

**必需参数**：

- `ALIBABA_CLOUD_ACCESS_KEY_ID`：访问密钥 ID，对应命令行参数 `--access-key-id`
- `ALIBABA_CLOUD_ACCESS_KEY_SECRET`：访问密钥 Secret，对应命令行参数 `--access-key-secret`
- `KMSTOOL_PLAINTEXT`：Base64 编码的明文，对应命令行参数 `--plaintext`
- `--endpoint`：KMS 专属网关地址，不含 `https://` 前缀，如 `kst-xxx.cryptoservice.kms.aliyuncs.com`
- `--key-id`：KMS 主密钥 ID，格式如 `key-xxxx`

**可选参数**：

- `ALIBABA_CLOUD_SECURITY_TOKEN`：临时安全令牌，使用 RAM Role 获取 STS 凭据时需要，对应命令行参数 `--security-token`
- `--encryption-context`：加密上下文，JSON 格式字符串（如 `'{"key":"value"}'`）（可选）
- `--ca-cert`：CA 证书文件路径，访问 KMS 专属网关时需要
- `--http-timeout`：HTTP 请求超时时间（如 `30s`、`1m`）（可选）

**输出**：

```json
{"ciphertext":"<base64-encoded-ciphertext>"}
```

**示例**：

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

**注意**：

- `encrypt` 是普通 KMS Encrypt 调用，不使用 ECS 远程证明机制。
- 加密后的密文可以存储在实例或外部存储中，后续在 ECS 实例上使用 `decrypt` 时才会进行远程证明。


## 在代码中使用

示例使用 Go 语言通过执行 `kmstool-instance-cli` 并解析 JSON 获取输出中的 `ciphertext`、`plaintext` 字段。敏感参数通过 `cmd.Env` 传入，不出现在子进程参数列表中；`cmd.Env` 需包含 `os.Environ()` 以继承父进程环境。其他语言可使用类似方式调用 CLI 工具并解析输出来获取结果。

### 生成数据密钥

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

### 解密数据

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

