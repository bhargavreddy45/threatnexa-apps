# ThreatNexa Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| Latest release (`v1.0.x`) | Yes |
| Older releases | No (please update to the latest release) |

## Reporting a Vulnerability

If you discover a security vulnerability in ThreatNexa, please report it privately before disclosing publicly:

- **Email:** `contact@threatnexa.in`
- **Subject:** `[Security Report] <short summary>`
- Include steps to reproduce, affected app (`Admin`, `Level 1`, `Level 2`, or `Level 3`), and potential impact.

We aim to acknowledge reports within **48 hours** and provide remediation timelines once triaged.

## Automated Release Security Controls

Every commit pushed to `main` or opened as a Pull Request passes through automated CI security gates:

1. **Secret Scanning (`gitleaks`):** Prevents hardcoded API keys or credentials from entering the repository.
2. **Frontend Validation (`node --check`):** Validates JavaScript syntax across all 4 role-locked desktop bundles.
3. **Dependency Auditing (`cargo audit` + Dependabot):** Scans Rust crates for known CVEs and opens automated weekly dependency update PRs.
4. **Software Bill of Materials (SBOM):** Generates `threatnexa-sbom.cdx.json` (CycloneDX) attached to every release.
5. **Integrity & Provenance:** Publishes `SHA256SUMS.txt` checksums (and optional Authenticode code signing via CI secrets plus GitHub Artifact Attestations on public repos).
