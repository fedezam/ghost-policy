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
- This repository is a policy supervisor, not Ghost's runtime, habitat reader, or private control plane. Any component that reads private Ghost data must run in a separate private trust domain and must never publish private snapshots or credentials here.

## Operational status

The repository has a verifier, schemas, tests, and a dedicated private-source validation workflow pinned by Git blob SHA. The repository owner reports that `main` is protected with required pull requests, required status checks, required conversation resolution, and no bypass. These repository settings are administrative controls, not properties established by this source tree.

The external validation workflow is present on the private source repository's default branch and its blob SHA matches the value pinned in `policy/policy.json`. The remaining activation prerequisite visible in this repository is the public approval-key PEM at `trust/approval-public.pem`; its fingerprint is already pinned in policy. A runtime read-only source token must also be supplied securely to the verifier when it is invoked.

Until the public key file is installed and an end-to-end evidence verification succeeds, treat this repository as a prepared supervisor, not as a fully activated operational trust anchor.

## Separation of responsibilities

- **Ghost habitat:** private source, memory, runtime and evolution.
- **Private controller:** obtains bounded, read-only context from the habitat and delivers it to Ghost. It must remain outside Ghost's writable surface.
- **Ghost Policy:** independently verifies signed candidates and external CI evidence. It does not fetch or publish Ghost snapshots and does not execute candidate code.
- **Human:** retains authority over approvals and high-impact operations.

See:
- [Policy boundary](docs/POLICY_BOUNDARY.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Integration contract](docs/INTEGRATION_CONTRACT.md)
- [External workflow requirements](docs/EXTERNAL_WORKFLOW_REQUIREMENTS.md)
