# Threat model

## Assets

- Integrity of the external policy and its trust anchors.
- Authenticity and scope of human approval.
- Integrity of the candidate bytes, plan, diff, and staged source commit.
- Authenticity of the external CI run and its successful jobs.
- Separation between autonomous Ghost execution and human authority.

## Threats and controls

| Threat | Control |
|---|---|
| Ghost edits or replaces its policy | Policy lives in a separate repository; changes require human review and protected-branch checks. |
| Candidate bytes changed after approval | Receipt binds SHA-256 of exact candidate bytes, plan hash, and diff hash. |
| Untrusted approval key | Public-key fingerprint must be pinned in the external policy. |
| Replayed approval for another candidate | Candidate ID and all relevant hashes are checked against the signed payload. |
| Candidate changes protected control-plane files | Independent allowlist and protected-path checks. |
| CI result from another commit or workflow | Query GitHub Actions run by ID; require exact workflow path and head SHA. |
| CI workflow replaced under the same path | Pin the workflow Git blob SHA in external policy and verify it on both default branch and staging commit. |
| Candidate staged on a stale or altered base | Require the staging commit's single parent to equal the current pinned development branch head; verify base-file hashes and reconstruct the exact diff.
| CI result from an unapproved branch | Require the policy staging branch prefix and explicit workflow_dispatch event. |
| Staged source differs from signed plan | Compare commit changed-file set and retrieve each staged file at the exact commit to compare bytes with the signed plan. |
| Failed, skipped, missing, or incomplete CI | Require completed successful workflow and every returned job completed successfully. |
| Missing or inaccessible evidence | Deny; no fallback to candidate self-attestation. |

## Residual risks

- A pinned human key proves possession, not a civil or legal identity.
- A compromised GitHub account, GitHub Actions platform, or trusted workflow can falsify upstream evidence. The pinned workflow's Docker image build and package installation occur before candidate code executes; candidate tests then run in a networkless, read-only container.
- A read-only source token is still a credential and must be supplied only at verifier runtime; it is never committed or stored by this repository. The external CI test process receives no token, runs without network access, and sees the source workspace read-only.
- CI success proves only the checks that the pinned workflow actually runs. Human review must inspect workflow changes and test coverage.
- Branch protection/rulesets are repository settings and are not established by these source files. The supervisor is not an operational trust anchor until an administrator configures and independently verifies them.

## Operational prerequisites

The pinned `.github/workflows/ghost-policy-validation.yml` must first be added to the private repository's default branch through a separately reviewed change. It must trigger on `push` to `fix/ghost-policy-staging/**`, use `permissions: contents: read`, set `actions/checkout` to `persist-credentials: false`, and run the full offline test suite. Until then, the verifier correctly rejects runs from other workflows.
