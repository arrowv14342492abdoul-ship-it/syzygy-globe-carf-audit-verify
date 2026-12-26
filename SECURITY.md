# Security Policy — `@syzygy-pqc/globe-carf-audit-verify`

- **Maintainer:** **Syzygy Holdings B.V.** (Netherlands · 100% EU Member State Owned Standalone Corporate Entity; ITAR-free).
- **Zero-Telemetry & Statutory Secrecy Posture:** This verifier executes 100% offline using only Node.js built-ins (`node:crypto`, `node:fs`, `node:path`) with zero external runtime dependencies and zero outbound network calls. No taxpayer return information (`26 U.S.C. §6103`), treaty-exchanged `CRS`/`CARF`/`GIR` records (`OECD MAAC Art. 22` / `EU DAC Art. 16`), or personal data (`GDPR Art. 22`) ever leave the operator's host.
- **Cryptographic Floor:** Canonical `SHA-512 || SHA3-512` dual-family transcripts paired with **`FIPS 204 ML-DSA-87` (`4,627 B`)** + **`FIPS 205 SLH-DSA-SHAKE-256s` (`29,792 B`)** + Goldilocks 64-query FRI `ZK-STARK` (`<4.7 ms` verify) structural validation.
- **Vulnerability Disclosure:** Report security or mathematical findings via GitHub Security Advisories at `arrowv14342492abdoul-ship-it/syzygy-globe-carf-audit-verify`.
