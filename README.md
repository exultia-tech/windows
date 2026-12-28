# [RETIRED in v2.5.21] Exultia Windows Server Host Daemon (`exultia.exe`)

> [!IMPORTANT]
> **Retired / Archived as of `v2.5.21` (December 2026):** The standalone Windows Server host daemon (`exultia.exe` / `install.ps1`) has been **retired** so Exultia focuses 100% of host daemon remediation on Linux `x86_64` servers (Ubuntu, Debian, Rocky/AlmaLinux/RHEL, Alpine, plus extended SUSE/Arch lab coverage).
>
> - **Active Linux Host Daemon (`exultia` / `xul`):** [`exultia-tech/linux`](https://github.com/exultia-tech/linux)
> - **Read-Only Windows Server CVE Advisories & PowerShell/GPO Playbooks:** [`https://exultia.tech/vantage?os=windows`](https://exultia.tech/vantage?os=windows)
> - **Unified Linux 9-Gate CI & 24-Sandbox Lab Reports:** [`exultia-tech/demo`](https://github.com/exultia-tech/demo)
>
> This repository is retained as a read-only historical archive under Elastic License 2.0 (`Elastic-2.0`). Signed `exultia.exe` release downloads return HTTP `410 Gone`, attestation requests return HTTP `404 Not Found`, and `install.ps1` exits safely without mutating hosts.

[![License: Elastic-2.0](https://img.shields.io/badge/License-Elastic--2.0-blue.svg)](LICENSE)
[![Status: Retired in v2.5.21](https://img.shields.io/badge/Status-Retired_in_v2.5.21-red.svg)](https://exultia.tech/vantage?os=windows)

Source-available Windows Server client agent for autonomous MSRC / WUA COM vulnerability patching, IIS / HTTP.sys / SMB / IPv6 zero-reboot compensating mitigations, pre-image registry & file rollback, NTFS `SYSTEM`/`Administrators` state isolation, and Ed25519 / SLSA L2 DSSE cryptographic provenance verification.

> Looking for the Linux daemon (`exultia` / `xul`)? See [`exultia-tech/linux`](https://github.com/exultia-tech/linux). All automated GitHub Actions verification & reproducible source-build proofs are centralized in [`exultia-tech/demo/actions`](https://github.com/exultia-tech/demo/actions).

## Trust & Component Architecture

Administrators run `exultia.exe` with `SYSTEM` / Administrator privileges. Publishing the complete daemon source under **Elastic License 2.0 (`Elastic-2.0`)** lets your security team inspect every line of Windows host execution code and verify deterministic builds against our signed SLSA L2 DSSE release attestations:

| Component | Repository / Model | Scope |
| --- | --- | --- |
| **Windows Server Host Daemon (`exultia.exe`)** | **This repository (`Elastic-2.0`)** | Native PE32+ client patching engine, WUA COM MSRC installer, IIS/HTTP.sys/SMB/IPv6 typed primitives, Ed25519/DSSE verifier, TUF self-update client, atomic JSON/JSONL rollback & Ed25519 hash-chained event ledger |
| **Linux Host Daemon (`exultia` / `xul`)** | [`exultia-tech/linux`](https://github.com/exultia-tech/linux) (`Elastic-2.0`) | `staticx` single-file ELF daemon for Ubuntu, Debian, Rocky/RHEL, and Alpine Linux (plus extended openSUSE/Arch best-effort coverage) + 78-control Linux compliance drift engine (Windows is audit-only / manual GPO) |
| **Unified Proof & 9-Gate CI Hub** | [`exultia-tech/demo`](https://github.com/exultia-tech/demo) (`GPL-3.0-or-later`) | Centralized GitHub Actions proofs: SLSA L2 DSSE release verification, reproducible source builds of `linux` & `windows`, 4-distro 9-gate black-box harness & rolling lab reports |
| **Vantage Engine, 28-Sandbox Lab, PureIDE, Exultia Coach** | **Hosted Cloud Service (`exultia.tech`)** | Threat ingestion (28 active primary sources incl. upstream ThreatFeed snapshot, 40,000+ advisories), fix compiler, lab validation orchestrator, hosted APIs, PureIDE Cloud Builder, 2,000-question Exultia Coach bank |

## Supported Windows Server Platforms (`x86_64`)

- **Windows Server 2025** (`x64`)
- **Windows Server 2022** (`x64`)
- **Windows Server 2019** (`x64`)
- **Windows Server 2016** (`x64`)

## Quick Install (Retired)

> `https://exultia.tech/install.ps1` has been retired in `v2.5.21` and exits safely with code `1` without making host changes. For Linux servers, install via `curl -fsSL https://exultia.tech/install.sh | sudo sh`. For Windows Server CVEs, use read-only PowerShell/GPO playbooks at [`https://exultia.tech/vantage?os=windows`](https://exultia.tech/vantage?os=windows).

## Cryptographic Root of Trust

All release binaries and Vantage feed records are verified locally against Exultia's compiled-in Root Ed25519 public key (and optional root-signed operational key delegations):

- **Root Ed25519 Public Key (`exultia-root-v1`):** `697387a02d023e171b2fc82d4d8b2cc2264816278caec71b191edad5fa570853`
- **Public Key Endpoint:** `https://exultia.tech/api/provenance/key`
- **Key Delegation Manifest:** `https://exultia.tech/releases/key_delegation.json`
- **Windows Release Attestation:** `https://exultia.tech/releases/exultia.exe.provenance.json`

There are **zero hardcoded private signing keys, zero secrets, zero internal infrastructure IPs, and zero phone-home telemetry endpoints** in this tree.

## Licensing

- **Elastic License 2.0 (`Elastic-2.0`):** Permanently source-available for full security auditing, reproducible SLSA Build Level 2 SHA-256 build verification, and evaluation or licensed deployment (see [LICENSE](LICENSE)).
- **Managed Service & Anti-Circumvention Restrictions:** Per Elastic License 2.0, providing the software to third parties as a managed or hosted service, or moving, changing, disabling, or circumventing license-key or entitlement verification checks in the software is strictly prohibited.
- **Flat Two-Tier Pricing:** **Community** (`$0` forever, full access to every Exultia product across unlimited hosts — Exultia Daemon, Vantage real-time feeds, PureIDE custom builds, and Exultia Coach simulator + API/LMS — governed by one shared global rate limit of 500 authenticated API calls/month across all products) and **Enterprise** (`$100/mo` monthly or `$80/mo` billed annually at `$960/yr` with a 14-day free trial — unlimited hosts, unlimited burst-limited API usage across every product, and bulk full-catalog exports `limit=all`). `exultia_pat_*` tokens and self-serve plans are available at [`https://exultia.tech/pricing`](https://exultia.tech/pricing) (governed by [`https://exultia.tech/terms`](https://exultia.tech/terms)).

## Reproducible Build & Unified CI Proofs

- **Live GitHub Actions Proofs:** All automated SLSA L2 DSSE release checks, reproducible from-source Linux & Windows builds, and 4-distro 9-gate OS verification runs execute centrally in [`exultia-tech/demo/actions`](https://github.com/exultia-tech/demo/actions).
- **Local Verification & Build:** See [BUILDING.md](BUILDING.md) to verify live SLSA L2 DSSE release attestations (`python scripts/verify-release-attestation.py`) and build `dist\exultia.exe` deterministically from source (`.\scripts\build-reproducible-windows.ps1 -VerifyDeterminism`).
- See [SECURITY.md](SECURITY.md) for coordinated vulnerability disclosure (`info@exultia.tech`).
