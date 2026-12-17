# uki-pcr-measurer 使用说明

[English](README.md)

`uki-pcr-measurer` 是一个静态度量工具，用于从 UKI 计算镜像启动后的 PCR 基准度量值，输出 JSON 格式的测量结果。

## 功能

- 按 TCG 规范计算 PCR4 的 SHA-256 测量值。
- 支持基于 systemd-stub 258 的 UKI。
- 输出 JSON 格式的基准值。

## 使用前提

1. 镜像需先通过 [cryptpilot](https://github.com/openanolis/cryptpilot) 完成 UKI 转化，且转化后的 UKI 必须基于 systemd-stub 258，以获取稳定的度量行为。
2. 使用 `measure-image-pcr.sh` 提取镜像时还需满足：
    - 执行环境为 Linux。
    - 执行用户应具备 `root` 权限。
    - 系统支持动态加载 `nbd` 内核模块，且存在空闲的 `/dev/nbd*` 设备节点。
    - 已安装下列命令行工具：`modprobe`、`qemu-nbd`、`qemu-img`、`mount`/`umount`、`lsblk`。
3. 直接使用 `uki-pcr-measurer --image` 针对已有 UKI 进行测量时无需 root 权限和以上系统依赖。

## 使用方法

### 对镜像计算基准度量值

执行以下命令， `measure-image-pcr.sh` 脚本会从镜像中提取 UKI，并根据其计算基准度量值。

```bash
sudo bash measure-image-pcr.sh -i "/path/to/image.qcow2"
```
| 参数 | 说明 |
| --- | --- |
| `-i`、`--input` | 磁盘镜像路径 |
| `-o`、`--output` | 将提取出的 UKI 文件保留到该路径，默认使用临时文件并在结束后删除 |
| `--json` | 同时将输出的 JSON 结果保存到该路径的文件中 |

### 对 UKI 计算基准度量值

```bash
../bin/uki-pcr-measurer --image UKI.EFI
```

| 参数 | 说明 |
| --- | --- |
| `--image` | UKI 文件路径 |

## 输出格式

输出一个 JSON 对象，例如：

```json
{
  "Measurements": {
    "HashAlgorithm": "SHA256",
    "PCR4": "<64 位十六进制字符串>",
    "PCR12": "0000000000000000000000000000000000000000000000000000000000000000"
  }
}
```

`PCR4` 为 64 个字符的十六进制字符串，记录固件对整个 UKI PE 镜像的度量结果。
`PCR12` 用于度量运行时可变的启动参数，在标准 UKI 启动流程中，该寄存器不发生扩展事件并保持全零值，以此证明启动过程中未发生参数注入。
