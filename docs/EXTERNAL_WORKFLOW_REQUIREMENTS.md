# Required private-source validation workflow

The external policy gate is intentionally pinned to this workflow path:

`.github/workflows/ghost-policy-validation.yml`

The workflow has been observed on the default branch of `fedezam/prueba-ghost-`. Its Git blob SHA matches `required_workflow_blob_sha` in the external `policy/policy.json`. This satisfies the repository-presence and pinning prerequisite; the verifier independently checks the workflow on the default branch and on every exact staging commit.

Required properties:

- Trigger only on `push` to `fix/ghost-policy-staging/**`.
- `permissions: contents: read`.
- `actions/checkout` must set `persist-credentials: false`.
- No secrets, API keys, model credentials, or write-capable tokens.
- Pin the Docker base image by digest and pin Python dependencies to exact versions.
- Build the test image before executing repository code; execute the full suite inside a container with `--network none`, `--read-only`, a read-only workspace mount, dropped capabilities, and a writable temporary filesystem only.
- Fixed Python version and bounded job timeout.
- Run the complete offline runner test suite, including approval, promotion review, isolated verifier, executor, scheduler, and continuity tests.
- No network-dependent model calls, Notion writes, commits, pushes, merges, releases, or deployments.
- The workflow must not accept a candidate-provided test command or alter its own test scope.

GitHub Actions builds the pinned test image before running candidate code. The full suite runs with network disabled and the source workspace mounted read-only, with no credentials or secrets exposed to the test process. The verifier independently checks the GitHub run metadata, branch, exact head commit, all job conclusions, changed-file set, and the bytes of every staged file against the signed plan. It also pins the workflow Git blob SHA, checks the workflow file on both default branch and staging commit, requires the staging commit to be a direct child of the current `design/ghost-continuity-runner-v1` head, validates base-file hashes, and reconstructs the signed diff from GitHub's parent/commit file contents.

The workflow's presence and blob pin are now verified. Operational acceptance still depends on successful real staging evidence being checked by the external verifier; a workflow file existing is not itself proof that a candidate has passed.
