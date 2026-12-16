# Alibaba Cloud Attestation SDK and Command-Line Tools

[Simplified Chinese](README_zh.md)

This repository contains SDKs and supporting command-line tools related to Alibaba Cloud attestation, providing support for various attestation scenarios. For security capability descriptions of each scenario, see [Overview of Alibaba Cloud Security Capabilities](https://help.aliyun.com/zh/ecs/user-guide/overview-of-security-capability).

| Solution | Description | Documentation |
| --- | --- | --- |
| ECS attestation | Alibaba Cloud ECS vTPM remote attestation solution | [English](ecs-attestation/README.md) |



## Repository Layout

```text
alibabacloud-attestation
├── sdk/                      # Alibaba Cloud attestation SDK
│   ├── attest/
│   │   └── vtpm/
│   └── kms/
└── ecs-attestation/          # vTPM-based attestation solution for ECS scenarios
    ├── kmstool-instance-cli/
    └── uki-pcr-measurer/
```


## License

This project is licensed under the [Apache License 2.0](LICENSE).
