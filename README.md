# Ghost Policy

Independent, public policy supervisor for the Ghost continuity and promotion pipeline.

This repository is intentionally separate from the private Ghost implementation repository. It contains only public policy code, schemas, contracts, allowlists, public-key trust configuration, verification workflows, tests, and safe documentation.

## Security boundary

- Ghost may submit a candidate and evidence; it cannot change this repository's trusted policy.
- No private Ghost source, private candidate contents, snapshots, user data, credentials, tokens, or private keys belong here.
- No workflow in this repository may auto-merge, promote, release, or deploy a candidate.
- A passing policy check is evidence for human review, not authorization to promote.
- Human approval remains external to the autonomous Ghost process.
- Policy changes require independent human review and passing checks on the protected default branch.

## Initial status

The repository bootstrap is in progress. The verifier and schemas are being tested in a dedicated branch. Until branch protection / rulesets are configured and verified, the trusted public key is pinned, and the dedicated external validation workflow exists on the private source repository's default branch, this repository must be treated as **not yet an operational trust anchor**.

See:
- [Policy boundary](docs/POLICY_BOUNDARY.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Integration contract](docs/INTEGRATION_CONTRACT.md)
