# 来源、署名与许可证说明

本项目（`reloc-revived`）是独立编写的 Go 程序，合并了两项公开工作，并按 AGPL-3.0 分发（见 `LICENSE`）。

## 1. CVE-2026-114015（畸形叶证书绕过）

- 概念与公开 PoC：[acheong08/CVE-2026-114015](https://github.com/acheong08/CVE-2026-114015)
- `attacker.go` 依据公开 PoC 描述的思路独立实现：生成 RSA 2048 攻击者密钥，构造只含 `TBSCertificate`（外层 `SEQUENCE` 中缺 `signatureAlgorithm` / `signatureValue`）的畸形叶证书，并与从真实源站抓取的证书链组合发送。原仓库未附 LICENSE 文件，本项目未复制其源码文件，仅做思路与出处署名。
- 漏洞背景参考：Apple 安全公告（[iPadOS 17.7.12 / CVE-2026-114015](https://support.apple.com/en-us/150284)、[iOS/iPadOS 27.3.1](https://support.apple.com/en-us/150281)）与 [Supernetworks writeup](https://www.supernetworks.org/pages/blog/never-a-boring-ssl)。

## 2. 上游网络定位改写来源

- 原项目：Yu9191/wloc（AGPL-3.0）。
