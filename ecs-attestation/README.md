# ECS vTPM Remote Attestation Tools

[中文](README_zh.md)

This directory provides the command line tools required by the Alibaba Cloud ECS vTPM remote attestation solution.

| Tool | Description |
| --- | --- |
| uki-pcr-measurer | Extracts the UKI from an ECS image, computes PCR baseline values, and generates the remote attestation baseline. |
| kmstool-instance-cli | Performs remote attestation based on the vTPM state of the current ECS instance, and uses this attestation to authenticate to KMS to obtain confidential data. |

> [!WARNING] **Security Warning: Prevent Credential Leakage**
>
> **Configure sensitive credentials such as AK/SK via environment variables; using a RAM role to obtain short-lived STS credentials is recommended**, to avoid sensitive data leaking into process listings or shell history.

## Requirements

- **uki-pcr-measurer** (Linux only): when extracting a UKI, the script uses `qemu-nbd` to mount the target ECS image in read-only mode. The following conditions must be met:
    1. The executing user must have `root` privileges.
    2. The system supports dynamically loading the `nbd` kernel module, and free `/dev/nbd*` device nodes exist.
    3. The following command line tools must be installed: `modprobe`, `qemu-nbd`, `qemu-img`, `mount`/`umount`, `lsblk`.
- **kmstool-instance-cli**:
    1. The tool must run on an ECS instance with vTPM enabled.
    2. When accessing KMS with remote attestation, you need to create a KMS instance and master key, and obtain the KMS instance's dedicated gateway Endpoint and CA Certificate.


## Building the Tools

Run the commands in the directory containing this document (`ecs-attestation`); Go 1.25.0 or later is required:

```bash
make build
./bin/kmstool-instance-cli version
./bin/uki-pcr-measurer version
```

The build artifacts are located in `bin/` under the current directory. For detailed usage, see:
- [uki-pcr-measurer guide](uki-pcr-measurer/README.md)
- [kmstool-instance-cli guide](kmstool-instance-cli/README.md)

## Usage Example

This example demonstrates the complete process from building a trusted image, computing PCR measurements, and configuring RAM permission policies, to accessing Alibaba Cloud KMS via ECS vTPM remote attestation.

### Using uki-pcr-measurer

#### Prerequisites

*   Trusted image requirements: supports **x86_64** images in .qcow2 / .vhd / .img format for Alibaba Cloud Linux 3 and Alibaba Cloud Linux 4.

*   Build environment: [Docker must be installed](https://help.aliyun.com/zh/ecs/user-guide/install-and-use-docker) (or a compatible container runtime), and loading the `nbd` kernel module must be supported.


#### Step 1: Prepare the Container Runtime Environment

```shell
# 1. Load the nbd kernel module in the build environment (image conversion needs to access the disk image via NBD)
sudo modprobe nbd max_part=8

# 2. Pull the official cryptpilot container image, which includes all tools such as image hardening and conversion.
docker pull ghcr.io/openanolis/cryptpilot-fde:0.10.0

# 3. Start a long-running container; after all operations are complete, the container can be removed
export WORK="$HOME/ecs-uki"
mkdir -p "$WORK"
docker run -d --name cryptpilot \
    --privileged --ipc=host \
    -v /run/udev/control:/run/udev/control \
    -v /dev:/dev \
    -v "$WORK":"$WORK" -w "$WORK" -e WORK \
    ghcr.io/openanolis/cryptpilot-fde:0.10.0 sleep infinity

# 4. Enter the container and verify that the tools are available
docker exec -it cryptpilot bash
cryptpilot-fde-host --version
```

#### Step 2: Prepare the ECS Image for Remote Attestation

1.  Prepare the source disk image

    Taking the Alinux4 image as an example, first [download the latest image](https://mirrors.aliyun.com/alinux/4/image) from the official website, then install the required trusted software in the image as needed.

    ```shell
    dnf install wget
    wget -O "$WORK/alinux4.qcow2" https://alinux4.oss-cn-beijing.aliyuncs.com/images/aliyun_4_x64_20G_nocloud_alibase_20261103.qcow2
    ```

2.  Harden the image

    Hardening effectively reduces the attack surface, prevents unnecessary services or components from introducing security risks, and improves overall security.

    In partial mode, the tool disables O&M channels such as Cloud Assistant and hardens the SSH configuration. After hardening, only key-based SSH login is allowed; prepare your public key in advance. To completely uninstall the SSH service, refer to [Image Hardening](https://help.aliyun.com/zh/ecs/user-guide/disk-measurement-and-encryption-protection-for-confidential-computing-instances#baa70275c2ga6).

    ```shell
    # Place the public key in the $WORK directory and run inside the container
    cryptpilot-enhance \
        --mode partial \
        --image "$WORK/alinux4.qcow2" \
        --ssh-key "$WORK/your_key.pub"
    ```

    Configure the root filesystem as read-only and verify integrity with dm-verity. Use the following configuration to set the rootfs volume unencrypted and the delta volume non-persistent.

    ```shell
    # Run inside the container
    mkdir -p $WORK/config/
    cat > "$WORK/config/fde.toml" <<'EOF'
    [rootfs]
    delta_location = "disk"

    [delta]
    integrity = false

    [delta.encrypt.otp]
    EOF
    ```

3.  Convert the image
    Convert the ECS instance image into a UKI image file. The systemd-stub version must be set to 258 to support secure, stable, and pre-computable measurement behavior.
    ```shell
    # Run the conversion inside the container
    # Install kmstool-instance-cli in the image to interact with KMS via ECS vTPM remote attestation.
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

#### Step 3: Compute the Measurement Baseline Offline

1.  Compute baseline measurement values for the image.

    ```shell
    sudo wget -P /root https://github.com/aliyun/alibabacloud-attestation/releases/download/v0.1.0/uki-pcr-measurer_0.1.0_linux_amd64.rpm
    sudo dnf install /root/uki-pcr-measurer_0.1.0_linux_amd64.rpm
    sudo measure-image-pcr.sh -i "$WORK/alinux4-uki.qcow2"
    ```

    Output baseline values in the following format:

    ```json
    {
        "Measurements": {
            "HashAlgorithm": "SHA256",
            "PCR4": "80f3*********************************************************7c4",
            "PCR12": "0000000000000000000000000000000000000000000000000000000000000000"
        }
    }
    ```

#### Step 4: Import the Custom Image and Create a Confidential Instance

1.  Import the custom image.


    For the custom image import procedure, refer to [Import a Custom Image](https://help.aliyun.com/zh/ecs/user-guide/import-a-custom-image). On the **Import Image** form page, make the following settings:

    *   Operating system type: select **Linux**

    *   Architecture: select **64-bit operating system**

    *   Boot mode: select **UEFI**


2.  After the import succeeds, in the **ECS console**, click **Images** in the left sidebar, click the imported image to open its details page, and change **NVMe Driver** in Basic Information to **Supported**.


#### Step 5: Create an ECS Instance with Remote Attestation Using the Imported Custom Image

1.  Click **Create Instance** in the upper right corner of the image details page.

2.  Click the **Custom Image** tab, select the imported trusted image, and check **Trusted System**.

3.  For **Login Credential**, select **Use image preset password**. The public key was injected during image hardening, so you should log in to the image using the corresponding key.

4.  Configure a [**RAM Role**](https://help.aliyun.com/zh/ecs/user-guide/attach-an-instance-ram-role-to-an-ecs-instance) for the instance.


### Using kmstool-instance-cli

#### Prerequisites

1.  Create a KMS instance and master key, and obtain the KMS instance's dedicated **Gateway Endpoint** and **CA Certificate**. Note that the ECS instance, KMS instance, and KMS key must be in the same region. For details, refer to [Purchase and Enable a KMS Instance](https://help.aliyun.com/zh/kms/key-management-service/user-guide/purchase-and-enable-a-kms-instance) and [Manage Keys](https://help.aliyun.com/zh/kms/key-management-service/user-guide/manage-keys-2).

2.  The KMS instance image version must be greater than or equal to **4.8.0**. Newly created KMS instances use the latest version by default; for existing instances whose image version is lower than 4.8.0, [upgrade the KMS instance image version](https://help.aliyun.com/zh/kms/key-management-service/user-guide/upgrade-the-image-version-of-a-kms-instance).

3.  The kmstool-instance-cli tool is already installed in the image.

#### Step 1: Configure the KMS Permission Policy

Create the following custom permission policy in the [RAM console](https://ram.console.aliyun.com/policies), replace the placeholders with actual values, and grant the policy to the RAM role configured for the instance. Note that this role must not obtain `kms:Decrypt` permission without PCR conditions through other permission policies. When such unconditional grants exist, PCR conditions cannot restrict that permission.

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

#### Step 2: Verify That a Legitimate Identity Can Obtain the Key

Log in to the trusted instance using the SSH key reserved earlier, and run the following commands to access KMS via ECS vTPM remote attestation and generate a data key.

```shell
IMDS_TOKEN=$(curl -s -X PUT "http://100.100.100.200/latest/api/token" \
  -H "X-aliyun-ecs-metadata-token-ttl-seconds: 180")
CRED=$(curl -s -H "X-aliyun-ecs-metadata-token: $IMDS_TOKEN" \
  http://100.100.100.200/latest/meta-data/ram/security-credentials/<ram-role-name>)
read -r AK SK TOKEN < <(printf '%s' "$CRED" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d["AccessKeyId"], d["AccessKeySecret"], d["SecurityToken"])')

export ALIBABA_CLOUD_ACCESS_KEY_ID=$AK
export ALIBABA_CLOUD_ACCESS_KEY_SECRET=$SK
export ALIBABA_CLOUD_SECURITY_TOKEN=$TOKEN
kmstool-instance-cli genkey \
  --endpoint kst-***.cryptoservice.kms.aliyuncs.com \
  --key-id key-*** \
  --ca-cert /path/to/PrivateKmsCA.pem
```

Expected output:

```shell
{"ciphertext":"**** (data key encrypted by the master key)","plaintext":"**** (temporary plaintext data key)"}
```

#### Step 3: Verify That an Illegitimate Identity Fails to Obtain the Key

1.  Modify the measurement baseline values in the RAM permission policy to values that do not match the ECS instance.

    ```shell
    {
      "kms:RecipientAttestation:InstanceTPMPCR4": "<wrong-pcr4>",
      "kms:RecipientAttestation:InstanceTPMPCR12": "<pcr12>"
    }
    ```

2.  Retry generating a data key by accessing KMS via ECS vTPM remote attestation


    ```shell
    kmstool-instance-cli genkey \
        --endpoint kst-***.cryptoservice.kms.aliyuncs.com \
        --access-key-id "$AK" --access-key-secret "$SK" --security-token "$TOKEN" \
        --key-id key-*** \
        --ca-cert /path/to/PrivateKmsCA.pem
    ```

    Expected output:

    ```shell
    Error: GenerateDataKey failed: KMSAPIError: KMS API GenerateDataKey failed (SDKError:
    StatusCode: 403
    Code: Forbidden.NoPermission
    Message: code: 403, This operation for acs:kms:<region-id>:<account-id>:key/<key-id> is forbidden by permission system. request id: ****
    Data: {"Code":"Forbidden.NoPermission","HttpStatus":403,"Message":"This operation for acs:kms:<region-id>:<account-id>:key/<key-id> is forbidden by permission system.","RequestId":"***"}
    )
    ```


## License

This project is licensed under the [Apache License 2.0](../LICENSE).
