# Building & Verifying Exultia Windows Server (`exultia.exe`) Reproducible Releases

This document explains how to audit, deterministically build, and verify Windows PE32+ release artifacts of the Exultia Host Daemon (`exultia.exe`) against published SLSA Build Level 2 / In-Toto DSSE attestations.

## 1. Verify Official SLSA L2 DSSE Release Attestations (Zero Build Required)

Every Windows binary distributed through `https://exultia.tech/install.ps1`, `https://exultia.tech/releases/SHA256SUMS.txt`, and `https://mirror.exultia.tech` is bound by an RFC 8032 Ed25519 DSSE envelope wrapping an In-Toto v1 statement.

Pinned Root Ed25519 Public Key (`exultia-root-v1`):

```text
697387a02d023e171b2fc82d4d8b2cc2264816278caec71b191edad5fa570853
```

Run the standalone verification script (requires Python 3.8+ and `cryptography`):

```powershell
python scripts/verify-release-attestation.py --platform windows
```

It fetches `SHA256SUMS.txt`, `exultia.exe.provenance.json`, and `key_delegation.json` and independently verifies:
1. Any delegated key referenced in `dsseEnvelope.signatures[].keyid` is non-expired, unrevoked, authorized for role `attestation`, and root-signed by `697387a0...`.
2. The `DSSEv1` Pre-Authentication Encoding (`PAE`) signature passes Ed25519 verification.
3. The binary's SHA-256 equals `statement.subject[0].digest.sha256` and matches `SHA256SUMS.txt`.

## 2. Deterministic From-Source Windows PE32+ Build

Verify deterministic Windows PE32+ PyInstaller packaging from source (`SOURCE_DATE_EPOCH` + `PYTHONHASHSEED=0` + canonical temp staging path) on Windows 10+ / Windows Server x64 with Python 3.13:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip setuptools wheel cython pyinstaller certifi cryptography

$env:PYTHONHASHSEED = "0"
$env:SOURCE_DATE_EPOCH = "1765655651"
.\scripts\build-reproducible-windows.ps1 -VerifyDeterminism
.\dist\exultia.exe --version
.\dist\exultia.exe test --behavioral --json
python scripts/verify-release-attestation.py --platform windows --local-windows dist\exultia.exe
```

*(Note: Official signed `exultia.exe` production releases additionally pre-compile `exultia_cli/*.py` via Cython + MinGW `x86_64-w64-mingw32-gcc` `.pyd` extensions before PyInstaller packaging as recorded in `exultia.exe.provenance.json`; pass `-WithCython` when a local C compiler toolchain is installed, and use `--strict-hash-match` only when matching the exact CI release toolchain environment.)*

## 3. Automated GitHub Actions Proof Hub

All automated GitHub Actions verification runs—including live Root-delegated SLSA L2 DSSE release attestation checks, reproducible from-source builds of `exultia-tech/linux` and `exultia-tech/windows`, and 4-distro 9-gate black-box OS tests—are centralized in [`https://github.com/exultia-tech/demo/actions`](https://github.com/exultia-tech/demo/actions).
