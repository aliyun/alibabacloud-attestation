# ECS vTPM 远程证明相关工具

[English](README.md)

本目录提供阿里云 ECS vTPM 远程证明解决方案中所需的命令行工具。

| 工具名称 | 功能说明 |
| --- | --- |
| uki-pcr-measurer | 提取 ECS 镜像中的 UKI 并计算 PCR 基准值，生成远程证明基准。 |
| kmstool-instance-cli | 基于当前 ECS 实例的 vTPM 状态进行远程证明，并凭此证明向 KMS 认证以获取机密数据。 |

> [!WARNING] **安全警告：防范凭据泄露**
> 
> 建议**通过环境变量配置 AK/SK 等敏感凭据，推荐使用 RAM 角色换取短期 STS 凭证**，以避免敏感数据泄露至进程列表或 Shell 历史记录中。

## 使用条件

- **uki-pcr-measurer**（仅可在 Linux 环境使用）：提取 UKI 时，脚本会使用 `qemu-nbd` 以只读方式挂载待度量的 ECS 镜像。需满足以下条件：
    1. 执行用户应具备 `root` 权限。
    2. 系统支持动态加载 `nbd` 内核模块，且存在空闲的 `/dev/nbd*` 设备节点。
    3. 已安装下列命令行工具：`modprobe`、`qemu-nbd`、`qemu-img`、`mount`/`umount`、`lsblk`。
- **kmstool-instance-cli**：
    1. 工具必须在已启用 vTPM 的 ECS 实例上运行。
    2. 使用远程证明访问 KMS 时，需要创建 KMS 实例和主密钥，并获取 KMS 实例的专属网关 Endpoint 与 CA 证书。



## 工具构建

在本文档所在目录（`ecs-attestation`）下执行命令进行构建，需要预装 Go 1.25.0 及以上版本：

```bash
make build
./bin/kmstool-instance-cli version
./bin/uki-pcr-measurer version
```

构建产物位于当前目录的 `bin/` 下，具体使用说明详见：
- [uki-pcr-measurer 使用说明](uki-pcr-measurer/README_zh.md)
- [kmstool-instance-cli 使用说明](kmstool-instance-cli/README_zh.md)

## 使用示例

本示例完整演示从可信镜像构建、PCR 度量计算、RAM 权限策略配置，到基于 ECS vTPM 远程证明访问阿里云 KMS的完整过程。

### 使用 uki-pcr-measurer

#### 前置条件

*   可信镜像要求：支持 Alibaba Cloud Linux 3、Alibaba Cloud Linux 4 镜像的 .qcow2 / .vhd / .img 格式的 **x86\_64** 镜像。
    
*   构建环境：需[安装 Docker](https://help.aliyun.com/zh/ecs/user-guide/install-and-use-docker)（或兼容的容器运行时），并支持加载 `nbd` 内核模块。
    

#### 步骤1：准备容器运行环境

```shell
# 1. 构建环境中加载 nbd 内核模块（镜像转化需要通过 NBD 访问磁盘镜像）
sudo modprobe nbd max_part=8

# 2. 拉取 cryptpilot 工具官方容器镜像，包含镜像加固、转化等全部工具。
docker pull ghcr.io/openanolis/cryptpilot-fde:0.10.0

# 3. 启动常驻容器，全部操作完成后，可删除容器
export WORK="$HOME/ecs-uki"
mkdir -p "$WORK"
docker run -d --name cryptpilot \
    --privileged --ipc=host \
    -v /run/udev/control:/run/udev/control \
    -v /dev:/dev \
    -v "$WORK":"$WORK" -w "$WORK" -e WORK \
    ghcr.io/openanolis/cryptpilot-fde:0.10.0 sleep infinity

# 4. 进入容器并验证工具可用
docker exec -it cryptpilot bash
cryptpilot-fde-host --version
```

#### 步骤2：准备用于远程证明的ECS镜像

1.  准备源磁盘镜像
    
    以 Alinux4 镜像为例，首先从官网[下载最新的镜像](https://mirrors.aliyun.com/alinux/4/image)， 然后根据需求在镜像中安装所需的受信软件。
    
    ```shell
    dnf install wget
    wget -O "$WORK/alinux4.qcow2" https://alinux4.oss-cn-beijing.aliyuncs.com/images/aliyun_4_x64_20G_nocloud_alibase_20261103.qcow2
    ```
    
2.  加固镜像
    
    加固可有效减少攻击面，防止不必要的服务或组件引入安全风险，提升整体安全性。
    
    在 partial 模式下，工具将关闭云助手等运维通道，并强化 SSH 安全配置。强化后仅允许通过密钥进行 SSH 登录，请提前准备好您的公钥。若需完全卸载 SSH 服务，可以参考 [镜像加固](https://help.aliyun.com/zh/ecs/user-guide/disk-measurement-and-encryption-protection-for-confidential-computing-instances#baa70275c2ga6)。
    
    ```shell
    # 放置公钥到 $WORK 目录下，在容器内执行
    cryptpilot-enhance \
        --mode partial \
        --image "$WORK/alinux4.qcow2" \
        --ssh-key "$WORK/your_key.pub"
    ```
    
    配置根文件系统只读，并使用 dm-verity 校验完整性。使用以下配置，设置 rootfs 卷不加密且 delta 卷不持久化。
    
    ```shell
    # 在容器内执行
    mkdir -p $WORK/config/
    cat > "$WORK/config/fde.toml" <<'EOF'
    [rootfs]
    delta_location = "disk"

    [delta]
    integrity = false

    [delta.encrypt.otp]
    EOF
    ```
    
3.  转化镜像
    将 ECS 实例镜像转化为 UKI 镜像文件，需要指定systemd-stub版本为258，以支持安全稳定且可预计算的度量行为。
    ```shell
    # 在容器内执行转化
    # 在镜像内安装 kmstool-instance-cli 工具，基于ECS vTPM远程证明与KMS交互。
    wget -P /root https://github.com/aliyun/alibabacloud-attestation/releases/download/v0.1.0/kmstool-instance-cli_0.1.0_linux_amd64.rpm

    cryptpilot-convert \
        --in  "$WORK/alinux4.qcow2" \
        --out "$WORK/alinux4-uki.qcow2" \
        --config-dir "$WORK/config" \
        --rootfs-no-encryption \
        --uki \
        --uki-stub-version 258 \
        --package /root/cryptpilot-fde-guest-*.rpm \
        --package /root/kmstool-instance-cli_0.1.0_linux_amd64.rpm
    ```

#### 步骤3：离线计算度量基准

1.  对镜像计算基准度量值。

    ```shell
    sudo wget -P /root https://github.com/aliyun/alibabacloud-attestation/releases/download/v0.1.0/uki-pcr-measurer_0.1.0_linux_amd64.rpm
    sudo dnf install /root/uki-pcr-measurer_0.1.0_linux_amd64.rpm
    sudo measure-image-pcr.sh -i "$WORK/alinux4-uki.qcow2"
    ```

    输出如下格式的基准值

    ```json
    {
        "Measurements": {
            "HashAlgorithm": "SHA256",
            "PCR4": "80f3*********************************************************7c4",
            "PCR12": "0000000000000000000000000000000000000000000000000000000000000000"
        }
    }
    ```

#### 步骤4：导入自定义镜像并创建机密实例

1.  导入自定义镜像。
    

    导入自定义镜像的过程可参考 [导入自定义镜像](https://help.aliyun.com/zh/ecs/user-guide/import-a-custom-image)。在 **导入镜像** 的表单页面中，进行以下配置：

    *   操作系统类型选择 **Linux**
        
    *   系统架构选择 **64位操作系统**
        
    *   启动模式选择 **UEFI**
    

2.  导入成功后，在 **ECS控制台** 点击左侧栏中的 **镜像**，点击导入的镜像进入镜像详情页，将基本信息中的 **NVMe 驱动** 修改为 **支持**。
    

#### 步骤5：使用导入的自定义镜像创建支持远程证明的ECS实例

1.  在镜像详情页点击右上角的 **创建实例**。
    
2.  点击 **自定义镜像** 标签，选择导入的可信镜像，并选中 **可信系统**。
    
3.  登录凭证 选择 **使用镜像预设密码**，加固镜像环节已经注入了公钥，登录镜像应该使用对应密钥。
    
4.  为实例配置 [**RAM 角色**](https://help.aliyun.com/zh/ecs/user-guide/attach-an-instance-ram-role-to-an-ecs-instance)**。**
    

### 使用 kmstool-instance-cli

#### 前提要求

1.  创建 KMS 实例和主密钥，并获取 KMS 实例的专属**网关 Endpoint** 与 **CA 证书**，注意 ECS 实例、KMS 实例和 KMS 密钥需位于同一地域。具体操作参照[购买和启用 KMS 实例](https://help.aliyun.com/zh/kms/key-management-service/user-guide/purchase-and-enable-a-kms-instance)和[管理密钥](https://help.aliyun.com/zh/kms/key-management-service/user-guide/manage-keys-2)。
    
2.  KMS 实例的镜像版本需要大于等于 **4.8.0**。新创建的 KMS 实例默认为最新版本，历史创建的实例若镜像版本低于 4.8.0，需要 [升级KMS实例的镜像版本](https://help.aliyun.com/zh/kms/key-management-service/user-guide/upgrade-the-image-version-of-a-kms-instance)。
    
3.  镜像中已经安装 kmstool-instance-cli 工具。

#### 步骤1：配置KMS权限策略

在 [RAM 控制台](https://ram.console.aliyun.com/policies)创建以下自定义权限策略，将其中的占位符替换为实际值，并将策略授予实例配置的 RAM 角色。注意该角色不得通过其他权限策略获得不带 PCR 条件的 `kms:Decrypt` 权限。存在此类无条件授权时，PCR 条件无法限制该权限。

```json
{
  "Version": "1",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "kms:Decrypt",
        "kms:GenerateDataKey"
      ],
      "Resource": "acs:kms:<region-id>:<account-id>:key/<key-id>",
      "Condition": {
        "StringEquals": {
          "kms:RecipientAttestation:InstanceTPMPCR4": "<pcr4>",
          "kms:RecipientAttestation:InstanceTPMPCR12": "<pcr12>"
        }
      }
    },
    {
      "Effect": "Allow",
      "Action": "kms:Encrypt",
      "Resource": "acs:kms:<region-id>:<account-id>:key/<key-id>"
    }
  ]
}
```

#### 步骤2：验证合法身份获取密钥成功

使用前期预留的SSH密钥登录可信实例，执行以下代码，基于 ECS vTPM 远程证明访问 KMS，生成数据密钥。

```shell
IMDS_TOKEN=$(curl -s -X PUT "http://100.100.100.200/latest/api/token" \
  -H "X-aliyun-ecs-metadata-token-ttl-seconds: 180")
CRED=$(curl -s -H "X-aliyun-ecs-metadata-token: $IMDS_TOKEN" \
  http://100.100.100.200/latest/meta-data/ram/security-credentials/<RAM角色名称>)
read -r AK SK TOKEN < <(printf '%s' "$CRED" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d["AccessKeyId"], d["AccessKeySecret"], d["SecurityToken"])')

export ALIBABA_CLOUD_ACCESS_KEY_ID=$AK
export ALIBABA_CLOUD_ACCESS_KEY_SECRET=$SK
export ALIBABA_CLOUD_SECURITY_TOKEN=$TOKEN
kmstool-instance-cli genkey \
  --endpoint kst-***.cryptoservice.kms.aliyuncs.com \
  --key-id key-*** \
  --ca-cert /path/to/PrivateKmsCA.pem
```

预期输出：

```shell
{"ciphertext":"****（主密钥加密后的数据密钥）","plaintext":"****（临时明文数据密钥）"}
```

#### 步骤3：验证非法身份获取密钥失败

1.  修改 RAM 权限策略中的度量基准值为与 ECS 不匹配的值。
    
    ```shell
    {
      "kms:RecipientAttestation:InstanceTPMPCR4": "<错误的pcr4>",
      "kms:RecipientAttestation:InstanceTPMPCR12": "<pcr12>"
    }
    ```
    
2.  重新尝试基于ECS vTPM远程证明访问KMS生成数据密钥
    

    ```shell
    kmstool-instance-cli genkey \
        --endpoint kst-***.cryptoservice.kms.aliyuncs.com \
        --access-key-id "$AK" --access-key-secret "$SK" --security-token "$TOKEN" \
        --key-id key-*** \
        --ca-cert /path/to/PrivateKmsCA.pem
    ```

    预期输出：

    ```shell
    Error: GenerateDataKey failed: KMSAPIError: KMS API GenerateDataKey failed (SDKError:
    StatusCode: 403
    Code: Forbidden.NoPermission
    Message: code: 403, This operation for acs:kms:<region-id>:<account-id>:key/<key-id> is forbidden by permission system. request id: ****
    Data: {"Code":"Forbidden.NoPermission","HttpStatus":403,"Message":"This operation for acs:kms:<region-id>:<account-id>:key/<key-id> is forbidden by permission system.","RequestId":"***"}
    )
    ```


## 许可证

本项目基于 [Apache License 2.0](../LICENSE) 授权。
