# Internal Network & Host Security Assessment Toolkit

A Python-based internal assessment toolkit and lab for host discovery, service mapping, weak configuration checks, and remediation reporting across Linux/Windows-like targets.

## Security Disclaimer

This repository is a controlled lab toolkit and not a production penetration-testing framework.
Use only against infrastructure where you have explicit authorization.

## Purpose

This project demonstrates infrastructure-facing security review workflows: target discovery, service fingerprinting, protocol checks, evidence capture, risk classification, and report generation.

## Lab Topology

See [lab/topology.md](lab/topology.md).

## Architecture

```mermaid
flowchart TD
  A[Target Range Input] --> B[Discovery Module]
  B --> C[Service Mapping]
  C --> D[HTTP SSH TLS Checks]
  D --> E[Evidence Store]
  E --> F[Risk Classification]
  F --> G[Technical Report]
  F --> H[Executive Summary]
```

## Repository Structure

```text
infra-security-assessment-toolkit/
├── scanner/
├── checks/
├── reports/
├── lab/
├── evidence/
├── docs/
├── screenshots/
└── README.md
```

## Checks Implemented

- Host discovery against target list
- Port and service inventory
- HTTP header/config hygiene checks
- SSH banner exposure checks
- TLS handshake and certificate age checks
- Simple risk scoring and prioritization

## How To Run

```bash
python -m scanner.run_assessment --targets 127.0.0.1 --ports 22,80,443,8080,8443,2222
```

Outputs:

- `evidence/latest_scan.json`
- `reports/latest_technical_report.md`
- `reports/latest_executive_summary.md`

## Lab Deployment

```bash
docker compose -f lab/docker-compose.yml up --build
```

## Testing

```bash
pytest -q
```

## Evidence Format

See [evidence/sample_scan.json](evidence/sample_scan.json).

## Report Samples

- [reports/sample_technical_report.md](reports/sample_technical_report.md)
- [reports/sample_executive_summary.md](reports/sample_executive_summary.md)

## Documentation

- [docs/purpose.md](docs/purpose.md)
- [docs/workflow.md](docs/workflow.md)
- [docs/limitations.md](docs/limitations.md)
- [docs/security_disclaimer.md](docs/security_disclaimer.md)
- [docs/roadmap.md](docs/roadmap.md)

## Screenshots

8 evidence image placeholders are included:

- `screenshots/evidence_1.svg` ... `screenshots/evidence_8.svg`

## Known Limitations

- Lab-centric checks only; not a complete vulnerability scanner.
- No active exploitation logic outside controlled validation checks.
- Packet analysis integration is planned, not implemented.

## Resume-ready Bullets

- Developed a Python-based internal security assessment toolkit for host discovery, service fingerprinting, weak-configuration checks, and evidence-backed reporting in a controlled lab environment.
- Implemented reusable checks for exposed services, insecure defaults, and basic HTTP/TLS/SSH weaknesses to support repeatable infrastructure review workflows.
- Produced technical and executive-style outputs summarizing findings, risk level, affected assets, and remediation priorities.
