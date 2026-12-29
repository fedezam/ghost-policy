# Policy boundary

## Purpose

`ghost-policy` is an independent policy supervisor. It evaluates a proposed Ghost infrastructure candidate and its evidence. It is not a second Ghost runtime and does not execute candidate code.

## Trust domains

1. **Ghost source repository** — private implementation and candidate production.
2. **Human approval key** — private key kept outside Ghost and outside this repository.
3. **ghost-policy** — public policy, pinned public-key fingerprints, verifier, and tests.
4. **GitHub Actions on the private source repository** — external CI evidence, queried read-only by the verifier.
5. **Human reviewer** — makes the final decision after a policy result.

No one domain is allowed to impersonate another.

## Decision semantics

The verifier can return only `valid_for_human_review` or `denied`. A positive result means that the candidate, human signature, staging commit, and pinned CI run are mutually consistent under the current policy. It does not authorize merge, promotion, release, or deployment.

## Non-capabilities

The supervisor does not:
- receive or store the human private key;
- execute candidate code;
- write to the private source repository;
- create branches, commits, pull requests, releases, or deployments;
- change its own policy or trust anchors;
- call Notion or mutate canonical Ghost records;
- grant permissions or manage repository settings.

## Fail-closed requirements

Missing keys, missing tokens, stale/unknown policy versions, invalid signatures, hash mismatches, unapproved paths, absent CI, wrong workflow, wrong branch, wrong commit, failed jobs, or inaccessible evidence must deny review.
