# SBOM & Dockerfile Linter (example)

[![CI](https://github.com/GarciaVillenaLuis/container-image-vuln-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/GarciaVillenaLuis/container-image-vuln-scanner/actions/workflows/ci.yml) [![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

> A teaching-size SBOM/Dockerfile linter that shows the shape of supply-chain checks.

Parses CycloneDX/SPDX SBOM JSON and lints Dockerfiles, correlating components
against a small built-in example vulnerability set to demonstrate how
supply-chain gates are wired: parse, correlate, score, fail the build.

## Quick start

```bash
git clone https://github.com/GarciaVillenaLuis/container-image-vuln-scanner.git
cd container-image-vuln-scanner
python3 container_vuln_scanner.py --sbom samples/ --format table
python3 container_vuln_scanner.py --dockerfile Dockerfile --fail-on HIGH
```

## How it works

- `container_vuln_scanner.py` — SBOM parsing, example correlation and
  Dockerfile lint rules, standard library only, with tests.

## Limitations — read before relying on it

- **Example, not a scanner**: it does not pull images, run Trivy/Grype or
  query a vulnerability feed. The built-in correlation set is tiny and dated,
  so absence of findings means nothing. **Do not use it as a security gate**;
  use a maintained scanner with a live feed for that.

## Author

**Luis García Villena** — Security Transformation Analyst at Accenture, focused on
cybersecurity GRC and transformation (ISO 27001, NIST CSF 2.0, DORA, IAM,
third-party risk and cloud security). [LinkedIn](https://www.linkedin.com/in/luis-garcia-villena/)

Personal project, built and maintained outside work. No client or employer material.
Licensed under the [Apache License 2.0](LICENSE).
