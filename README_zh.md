# 阿里云远程证明 SDK 与命令行工具

[English](README.md)

本仓库包含阿里云远程证明相关的 SDK 及配套命令行工具，为各类远程证明场景提供支持。关于各种场景的安全能力说明，请查看 [阿里云安全能力概述](https://help.aliyun.com/zh/ecs/user-guide/overview-of-security-capability)。

| 解决方案 | 说明 | 文档 |
| --- | --- | --- |
| ECS 远程证明 | 阿里云 ECS vTPM 远程证明解决方案 | [简体中文](ecs-attestation/README_zh.md) |



## 目录结构

```text
alibabacloud-attestation
├── sdk/                      # 阿里云远程证明 SDK
│   ├── attest/
│   │   └── vtpm/
│   └── kms/
└── ecs-attestation/          # ECS 场景下基于 vTPM 的远程证明解决方案
    ├── kmstool-instance-cli/
    └── uki-pcr-measurer/
```


## 许可证

本项目基于 [Apache License 2.0](LICENSE) 授权。