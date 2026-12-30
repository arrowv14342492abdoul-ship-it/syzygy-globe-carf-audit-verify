# Security Policy — `@syzygy-pqc/globe-carf-audit-verify`

- **Maintainer:** **Syzygy Holdings B.V.** (Netherlands · 100% EU Member State Owned Standalone Corporate Entity; ITAR-free).
- **Offline Secrecy & Single-Dependency Posture:** Executes 100% offline with zero outbound network calls using Node.js built-ins plus **1 audited cryptographic dependency (`@noble/post-quantum@^0.8.0`)**. No taxpayer return information (`26 U.S.C. §6103`), treaty-exchanged `CRS`/`CARF`/`GIR` XML records (`OECD MAAC Art. 22` / `EU DAC Art. 16`), or personal data (`GDPR Art. 22`) ever leave the operator's host.
- **Cryptographic Verification:** Real **`FIPS 204 ML-DSA-87` (`4,627 B`)** + **`FIPS 205 SLH-DSA-SHAKE-256s` (`29,792 B`)** verification over canonical `SHA-512 || SHA3-512` dual-family transcripts (`TAX-029`), plus XXE-hardened structural XML validation (`<!DOCTYPE`/`<!ENTITY` blocked) for `CARF` and `DAC9 GIR`.
- **Reporting:** Report security vulnerabilities to `security@syzygy-pqc.eu` or via GitHub Security Advisories (`arrowv14342492abdoul-ship-it/syzygy-globe-carf-audit-verify`).
