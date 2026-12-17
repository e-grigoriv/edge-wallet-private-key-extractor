# edge-wallet

Edge Wallet Private Key Extractor is an open-source toolkit for edge wallet private key. It supports
offline recovery, BIP39 format validation and batch scanning of wallet backups and keys. The tool
works from local wallet backups and keys, validates BIP39 wordlists and checksums, and reports
matches without sending data off the machine.

## Download

[Latest release](../../releases/latest)

Compatibility: Windows, macOS and Linux.

Download the archive for your platform from the latest release, extract it, and run `edge-wallet --help` to confirm
the executable starts on your system.

<img src="assets/edge-wallet-windows-0d960c.jpg" width="730" alt="edge-wallet Windows">

<img src="assets/edge-wallet-linux-418aa8.png" width="730" alt="edge-wallet Linux">

<img src="assets/edge-wallet-macos-c3e0c7.jpg" width="730" alt="edge-wallet macOS">

## Result

![edge-wallet output summary](assets/edge-wallet-view1-bac406.png)

Run `edge-wallet run --config config.yaml` to produce the status summary shown above. Results are written locally and can be reviewed
before any follow-up work.

This release is provided as-is for local evaluation. Review inputs and outputs before using the tool
in production workflows.
