# Security Policy & Coordinated Vulnerability Disclosure

## Reporting a Vulnerability

Exultia Technologies, PBC welcomes responsible security research across our source-available local host daemon (`exultia` / `exultia.exe` / `xul`) and our hosted services.

- **Security & Operations Contact:** `info@exultia.tech`
- **Advisory & Provenance Root Key:** `https://exultia.tech/api/provenance/key` (`697387a02d023e171b2fc82d4d8b2cc2264816278caec71b191edad5fa570853`)

Please include:
1. Affected version (`exultia --version`) and OS / architecture (`uname -a` or Windows Server build number).
2. Clear reproduction steps or minimal proof-of-concept.
3. Assessment of security impact (e.g., local privilege escalation, signature/provenance bypass, parser flaw, secret exposure).

We aim to acknowledge reports within **48 hours** and provide coordinated remediation timelines before public disclosure.

## Supported Versions

Only the current release channel distributed via `https://exultia.tech/releases/SHA256SUMS.txt` and `https://mirror.exultia.tech/manifest.json` (auto-updated via TUF-signed manifests and SLSA L2 DSSE attestations) receives active security patches.

## Cryptographic Verification & Trust Boundaries

- Never bypass `--offline-skip-provenance` or custom trust roots in production.
- The local daemon executes **typed zero-shell primitives** (`package.ensure_version`, `app_package.ensure_version`, `proxy.install_guard`, `file.install_dropin`, `sysctl.ensure`, `firewall.ensure_rule`, `service.reload`, `registry.ensure_value`) plus WUA COM Windows updates rather than arbitrary unverified strings, and checks Ed25519 Digest v2 (`exultia-provenance-v2:...`) + `tuf-feed-v1` metadata signatures before mutating host state.
- Server-side Vantage feed compilation, multi-sandbox validation orchestrators, PureIDE Cloud Builder, and Exultia Coach exam banks (`/app/coach`) run as hosted cloud services behind authenticated APIs outside this repository.
