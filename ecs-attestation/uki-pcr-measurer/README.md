# uki-pcr-measurer Guide

[中文](README_zh.md)

`uki-pcr-measurer` is an offline measuring tool that computes the PCR baseline measurement values of an image after boot from its UKI, and outputs the measurement results in JSON format.

## Features

- Computes the SHA-256 measurement of PCR4 according to the TCG specification.
- Supports UKIs based on systemd-stub 258.
- Outputs baseline values in JSON format.

## Prerequisites

1. The image must first be converted to a UKI with [cryptpilot](https://github.com/openanolis/cryptpilot), and the converted UKI must be based on systemd-stub 258 to obtain stable measurement behavior.
2. Extracting an image with `measure-image-pcr.sh` additionally requires:
    - The executing environment is Linux.
    - The executing user must have `root` privileges.
    - The system supports dynamically loading the `nbd` kernel module, and free `/dev/nbd*` device nodes exist.
    - The following command line tools must be installed: `modprobe`, `qemu-nbd`, `qemu-img`, `mount`/`umount`, `lsblk`.
3. Measuring an existing UKI directly with `uki-pcr-measurer --image` does not require root privileges or the system dependencies above.

## Usage

### Measure Baseline Values for an Image

Run the following command; the `measure-image-pcr.sh` script extracts the UKI from the image and computes its baseline measurement values.

```bash
sudo bash measure-image-pcr.sh -i "/path/to/image.qcow2"
```
| Parameter | Description |
| --- | --- |
| `-i`, `--input` | Path to the disk image |
| `-o`, `--output` | Keep the extracted UKI file at this path; by default a temporary file is used and removed after the run |
| `--json` | Also save the output JSON result to a file at this path |

### Measure Baseline Values for a UKI

```bash
../bin/uki-pcr-measurer --image UKI.EFI
```

| Parameter | Description |
| --- | --- |
| `--image` | Path to the UKI file |

## Output Format

Outputs a single JSON object, for example:

```json
{
  "Measurements": {
    "HashAlgorithm": "SHA256",
    "PCR4": "<64-character hexadecimal string>",
    "PCR12": "0000000000000000000000000000000000000000000000000000000000000000"
  }
}
```

`PCR4` is a 64-character hexadecimal string, recording the firmware's measurement result of the entire UKI PE image.
`PCR12` measures runtime-mutable boot parameters; in the standard UKI boot flow, this register receives no extension events and remains all zeros, proving that no parameter injection occurred during boot.
