#!/usr/bin/env python3
"""Fail-closed verifier for signed Ghost candidates and external GitHub CI evidence.

This module never writes to the source repository and never promotes a candidate.
The source token is read at runtime from the caller's environment and is never
persisted or forwarded to a workflow.
"""
from __future__ import annotations

import argparse
import difflib
import datetime
import base64
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request
from urllib.parse import quote
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

POLICY_SCHEMA = "ghost.policy.policy.v1"
BUNDLE_SCHEMA = "ghost.policy.evidence-bundle.v1"
CANDIDATE_SCHEMA = "ghost.runner.promotion-candidate.v1"
RECEIPT_SCHEMA = "ghost.runner.human-approval-receipt.v1"
PAYLOAD_SCHEMA = "ghost.runner.human-approval.v1"
ALGORITHM = "RSA-2048-PSS-SHA256"


class PolicyError(ValueError):
    """A candidate or its evidence violates the external policy."""


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_json(path: str, maximum: int) -> tuple[dict, bytes]:
    raw = Path(path).read_bytes()
    if len(raw) > maximum:
        raise PolicyError(f"Input exceeds {maximum} bytes: {path}")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PolicyError(f"Invalid UTF-8 JSON: {path}") from exc
    if not isinstance(value, dict):
        raise PolicyError(f"JSON root must be an object: {path}")
    return value, raw


def api_get(url: str, token: str) -> dict:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": "Bearer " + token,
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "ghost-policy-supervisor/0.1"
        }
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            if response.status != 200:
                raise PolicyError(f"GitHub API returned HTTP {response.status}")
            value = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise PolicyError(f"GitHub API rejected evidence lookup: HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise PolicyError("GitHub API evidence lookup failed") from exc
    if not isinstance(value, dict):
        raise PolicyError("GitHub API returned an unexpected response")
    return value


def api_get_optional(url: str, token: str):
    try:
        return api_get(url, token)
    except PolicyError as exc:
        if "HTTP 404" in str(exc):
            return None
        raise


def validate_policy(policy: dict) -> None:
    if policy.get("schema") != POLICY_SCHEMA or policy.get("policy_version") != "1.0.0":
        raise PolicyError("Unknown or unsupported policy schema/version")
    for field in ("source_repository", "source_default_branch", "staging_base_branch",
                  "required_workflow_path", "required_workflow_blob_sha", "staging_branch_prefix"):
        if not isinstance(policy.get(field), str) or not policy[field]:
            raise PolicyError(f"Missing policy field: {field}")
    if not re.fullmatch(r"[0-9a-f]{40}", policy["required_workflow_blob_sha"]):
        raise PolicyError("Pinned workflow blob SHA must be 40 lowercase hexadecimal characters")
    if not isinstance(policy.get("trusted_signer_fingerprints"), list):
        raise PolicyError("Trusted signer list must be an array")
    if not policy["trusted_signer_fingerprints"]:
        raise PolicyError("No trusted human approval key is pinned; policy is intentionally fail-closed")


def safe_changed_path(path: object, policy: dict) -> str:
    if not isinstance(path, str) or not path or "\x00" in path:
        raise PolicyError("Invalid changed-file path")
    if path.startswith("/") or "\\" in path or re.match(r"^[A-Za-z]:", path):
        raise PolicyError(f"Non-relative or non-POSIX path rejected: {path}")
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise PolicyError(f"Path traversal rejected: {path}")
    if path in set(policy["protected_exact_paths"]):
        raise PolicyError(f"Protected control-plane path rejected: {path}")
    if path.startswith(".github/") or path.startswith("schemas/") or path.startswith("policy/"):
        raise PolicyError(f"Policy/workflow/schema changes require a separate human process: {path}")
    if not any(path.startswith(prefix) for prefix in policy["allowed_path_prefixes"]):
        raise PolicyError(f"Path outside the external allowlist: {path}")
    if path.startswith("tools/ghost_runner_") and not path.endswith(".py"):
        raise PolicyError(f"Only Python runner modules are allowed: {path}")
    if path.startswith("tests/test_ghost_runner_") and not path.endswith(".py"):
        raise PolicyError(f"Only Python runner tests are allowed: {path}")
    if path.startswith("docs/proofs/") and not path.endswith(".md"):
        raise PolicyError(f"Only Markdown proof records are allowed: {path}")
    return path


def validate_candidate(candidate: dict, candidate_raw: bytes, policy: dict) -> tuple[dict, list, dict]:
    if candidate.get("schema") != CANDIDATE_SCHEMA:
        raise PolicyError("Unknown promotion candidate schema")
    candidate_id = candidate.get("candidate_id")
    if not isinstance(candidate_id, str) or not re.fullmatch(
        r"promotion-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", candidate_id
    ):
        raise PolicyError("Invalid candidate_id")
    if candidate.get("status") != "awaiting_human_review" or candidate.get("approval_required") is not True:
        raise PolicyError("Candidate is not awaiting explicit human review")
    try:
        datetime.datetime.strptime(candidate.get("created_at_utc", ""), "%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError) as exc:
        raise PolicyError("Candidate created_at_utc is invalid") from exc
    if candidate.get("automatic_actions_performed") != []:
        raise PolicyError("Candidate reports automatic actions already performed")
    prohibited = candidate.get("automatic_actions_prohibited")
    if not isinstance(prohibited, list) or not set(policy["prohibited_actions"]).issubset(set(prohibited)):
        raise PolicyError("Candidate does not prohibit every policy-controlled action")

    plan = candidate.get("plan")
    if not isinstance(plan, dict) or plan.get("schema") != "ghost.infrastructure.change-plan.v1":
        raise PolicyError("Unknown change-plan schema")
    operations = plan.get("operations")
    if not isinstance(operations, list) or not 1 <= len(operations) <= 20:
        raise PolicyError("Change plan must contain 1-20 operations")
    paths = []
    contents = {}
    total_bytes = 0
    for operation in operations:
        if not isinstance(operation, dict) or operation.get("type") != "write_file":
            raise PolicyError("Only typed write_file operations are accepted")
        path = safe_changed_path(operation.get("path"), policy)
        content = operation.get("content")
        if not isinstance(content, str):
            raise PolicyError(f"File content must be UTF-8 text: {path}")
        content_bytes = content.encode("utf-8")
        if len(content_bytes) > 1024 * 1024:
            raise PolicyError(f"Planned file exceeds 1 MiB: {path}")
        total_bytes += len(content_bytes)
        if total_bytes > 5 * 1024 * 1024:
            raise PolicyError("Change plan exceeds 5 MiB total")
        expected_hash = operation.get("expected_sha256")
        if expected_hash is not None and (not isinstance(expected_hash, str) or
                                          not re.fullmatch(r"[0-9a-f]{64}", expected_hash)):
            raise PolicyError(f"Invalid expected_sha256: {path}")
        if path in contents:
            raise PolicyError(f"Duplicate plan path: {path}")
        paths.append(path)
        contents[path] = content.encode("utf-8")
    if candidate.get("plan_sha256") != sha256(canonical(plan)):
        raise PolicyError("Candidate plan_sha256 mismatch")
    diff = candidate.get("unified_diff")
    if not isinstance(diff, str) or not diff:
        raise PolicyError("Candidate unified_diff is empty")
    verification = candidate.get("verification")
    if not isinstance(verification, dict):
        raise PolicyError("Candidate is missing its verification record")
    if verification.get("diff_sha256") != sha256(diff.encode("utf-8")):
        raise PolicyError("Candidate diff hash mismatch")
    old_paths = re.findall(r"^--- a/(.+)$", diff, re.MULTILINE)
    new_paths = re.findall(r"^\+\+\+ b/(.+)$", diff, re.MULTILINE)
    if old_paths != paths or new_paths != paths:
        raise PolicyError("Unified diff paths do not match the signed plan")
    if verification.get("status") != "passed":
        raise PolicyError("Candidate's isolated verification did not pass")
    if verification.get("snapshot_isolated") is not True or verification.get("live_workspace_modified") is not False:
        raise PolicyError("Candidate does not attest isolated verification and unchanged live workspace")
    if type(verification.get("test_exit_code")) is not int or verification.get("test_exit_code") != 0:
        raise PolicyError("Candidate test exit code is not zero")
    if verification.get("test_timed_out") is not False:
        raise PolicyError("Candidate tests timed out or timeout status is absent")
    if not isinstance(verification.get("test_command"), list) or not verification["test_command"]:
        raise PolicyError("Candidate is missing its test command record")
    required_review = candidate.get("required_review")
    if not isinstance(required_review, list) or not required_review:
        raise PolicyError("Candidate is missing human review requirements")
    if verification.get("changed_files") != paths:
        raise PolicyError("Candidate changed_files does not match the signed plan")
    return plan, paths, contents


def verify_receipt(candidate: dict, candidate_raw: bytes, receipt: dict, public_key_path: str, policy: dict) -> str:
    if receipt.get("schema") != RECEIPT_SCHEMA or receipt.get("algorithm") != ALGORITHM:
        raise PolicyError("Unknown approval receipt schema or algorithm")
    payload = receipt.get("payload")
    if not isinstance(payload, dict) or payload.get("schema") != PAYLOAD_SCHEMA:
        raise PolicyError("Invalid human approval payload")
    public_key = serialization.load_pem_public_key(Path(public_key_path).read_bytes())
    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < 2048:
        raise PolicyError("Trusted approval key must be RSA with at least 2048 bits")
    fingerprint = sha256(public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ))
    if fingerprint not in policy["trusted_signer_fingerprints"]:
        raise PolicyError("Approval key fingerprint is not trusted by external policy")
    expected = {
        "schema": PAYLOAD_SCHEMA,
        "decision": "approve",
        "candidate_id": candidate["candidate_id"],
        "candidate_sha256": sha256(candidate_raw),
        "plan_sha256": candidate["plan_sha256"],
        "diff_sha256": candidate["verification"]["diff_sha256"],
        "human_confirmation": "APPROVE " + candidate["candidate_id"],
        "signer_key_sha256": fingerprint
    }
    for key, value in expected.items():
        if payload.get(key) != value:
            raise PolicyError(f"Approval receipt binding mismatch: {key}")
    try:
        datetime.datetime.strptime(payload.get("reviewed_at_utc", ""), "%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError) as exc:
        raise PolicyError("Approval receipt reviewed_at_utc is invalid") from exc
    signature = base64.b64decode(receipt.get("signature_base64", ""), validate=True)
    try:
        public_key.verify(
            signature, canonical(payload),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
    except Exception as exc:
        raise PolicyError("Human approval signature is invalid") from exc
    return fingerprint


def verify_github_evidence(evidence: dict, policy: dict, token: str, candidate_paths: list,
                           planned_contents: dict, plan: dict, expected_diff: str) -> dict:
    if evidence.get("schema") != "ghost.policy.github-ci-evidence.v1":
        raise PolicyError("Unknown GitHub CI evidence schema")
    run_id = evidence.get("workflow_run_id")
    commit_sha = evidence.get("staging_commit_sha")
    if not isinstance(run_id, int) or run_id <= 0:
        raise PolicyError("A workflow_run_id is required")
    if not isinstance(commit_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", commit_sha):
        raise PolicyError("A full staging_commit_sha is required")

    repo = policy["source_repository"]
    api = "https://api.github.com/repos/" + repo
    run = api_get(f"{api}/actions/runs/{run_id}", token)
    if run.get("repository", {}).get("full_name") != repo:
        raise PolicyError("Workflow run belongs to a different repository")
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        raise PolicyError("External GitHub Actions run is not completed successfully")
    workflow_path = run.get("path", "").split("@", 1)[0]
    if workflow_path != policy["required_workflow_path"]:
        raise PolicyError("Workflow path is not the policy-pinned workflow")
    if run.get("head_sha") != commit_sha:
        raise PolicyError("Workflow run head SHA does not match staging_commit_sha")
    branch = run.get("head_branch", "")
    if not isinstance(branch, str) or not branch.startswith(policy["staging_branch_prefix"]):
        raise PolicyError("CI run did not execute on an approved staging branch")
    if run.get("event") != "push":
        raise PolicyError("Only a direct push validation on the policy staging branch is accepted")

    # Pin the workflow's Git blob on both the default branch and the exact staged commit.
    workflow_default = api_get(
        f"{api}/contents/{workflow_path}?ref={quote(policy['source_default_branch'], safe='')}", token
    )
    if workflow_default.get("type") != "file" or workflow_default.get("sha") != policy["required_workflow_blob_sha"]:
        raise PolicyError("Default-branch CI workflow blob differs from the externally pinned version")

    jobs = api_get(f"{api}/actions/runs/{run_id}/jobs?per_page=100", token)
    job_rows = jobs.get("jobs")
    if not isinstance(job_rows, list) or not job_rows:
        raise PolicyError("Workflow run contains no verifiable jobs")
    if jobs.get("total_count") != len(job_rows):
        raise PolicyError("Workflow job listing is incomplete; pagination is not accepted")
    if any(job.get("status") != "completed" or job.get("conclusion") != "success" for job in job_rows):
        raise PolicyError("At least one external CI job did not complete successfully")

    commit = api_get(f"{api}/commits/{commit_sha}", token)
    parents = commit.get("parents")
    if not isinstance(parents, list) or len(parents) != 1:
        raise PolicyError("Staging commit must have exactly one parent")
    parent_sha = parents[0].get("sha")
    if not isinstance(parent_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", parent_sha):
        raise PolicyError("Staging commit parent SHA is invalid")

    # Require the staging commit to be a direct child of the current trusted development branch.
    base_branch = policy["staging_base_branch"]
    base_ref = api_get(f"{api}/branches/{quote(base_branch, safe='')}", token)
    current_base_sha = base_ref.get("commit", {}).get("sha")
    if current_base_sha != parent_sha:
        raise PolicyError("Staging commit is not based on the current policy-pinned source branch head")

    changed = commit.get("files")
    if not isinstance(changed, list):
        raise PolicyError("GitHub did not return the staging commit file list")
    actual_paths = sorted(item.get("filename") for item in changed)
    if actual_paths != sorted(candidate_paths):
        raise PolicyError("Staging commit changed-file set does not match the signed candidate plan")

    workflow_staged = api_get(f"{api}/contents/{workflow_path}?ref={commit_sha}", token)
    if workflow_staged.get("type") != "file" or workflow_staged.get("sha") != policy["required_workflow_blob_sha"]:
        raise PolicyError("Staging commit contains a different or modified CI workflow")

    diff_chunks = []
    for operation in plan["operations"]:
        path = operation["path"]
        expected_old_hash = operation.get("expected_sha256")
        old_record = api_get_optional(f"{api}/contents/{path}?ref={parent_sha}", token)
        if expected_old_hash is None:
            if old_record is not None:
                raise PolicyError(f"Plan expected a new file but the base already contains it: {path}")
            old_bytes = b""
        else:
            if old_record is None or old_record.get("type") != "file":
                raise PolicyError(f"Plan expected an existing base file but it is absent: {path}")
            old_bytes = base64.b64decode(old_record.get("content", ""), validate=False)
            if sha256(old_bytes) != expected_old_hash:
                raise PolicyError(f"Base file hash does not match signed expected_sha256: {path}")

        staged_record = api_get(f"{api}/contents/{path}?ref={commit_sha}", token)
        if staged_record.get("type") != "file" or staged_record.get("encoding") != "base64":
            raise PolicyError(f"Staged file is not a regular base64 GitHub file: {path}")
        actual_bytes = base64.b64decode(staged_record.get("content", ""), validate=False)
        expected_bytes = planned_contents[path]
        if sha256(actual_bytes) != sha256(expected_bytes):
            raise PolicyError(f"Staged file bytes do not match signed plan: {path}")

        try:
            before = old_bytes.decode("utf-8").splitlines(True)
            after = actual_bytes.decode("utf-8").splitlines(True)
        except UnicodeDecodeError as exc:
            raise PolicyError(f"Staged or base file is not UTF-8 text: {path}") from exc
        diff_chunks.extend(difflib.unified_diff(
            before, after, fromfile="a/" + path, tofile="b/" + path
        ))

    reconstructed_diff = "".join(diff_chunks)
    if reconstructed_diff != expected_diff:
        raise PolicyError("Signed candidate diff does not match the independently reconstructed commit diff")

    return {
        "workflow_run_id": run_id,
        "workflow_path": workflow_path,
        "workflow_blob_sha": policy["required_workflow_blob_sha"],
        "workflow_conclusion": run.get("conclusion"),
        "staging_branch": branch,
        "staging_commit_sha": commit_sha,
        "staging_parent_sha": parent_sha,
        "staging_base_branch": base_branch,
        "verified_jobs": len(job_rows),
        "changed_files": actual_paths
    }


def verify_bundle(bundle_path: str, policy_path: str, public_key_path: str, token: str) -> dict:
    policy, _ = load_json(policy_path, 1024 * 1024)
    validate_policy(policy)
    bundle, _ = load_json(bundle_path, 32 * 1024 * 1024)
    if bundle.get("schema") != BUNDLE_SCHEMA:
        raise PolicyError("Unknown evidence bundle schema")
    candidate_raw_b64 = bundle.get("candidate_raw_base64")
    if not isinstance(candidate_raw_b64, str):
        raise PolicyError("Evidence bundle must include candidate_raw_base64 to preserve the signed bytes")
    try:
        candidate_raw = base64.b64decode(candidate_raw_b64, validate=True)
        candidate = json.loads(candidate_raw.decode("utf-8"))
    except Exception as exc:
        raise PolicyError("candidate_raw_base64 is not valid UTF-8 JSON") from exc
    if len(candidate_raw) > policy["maximum_candidate_bytes"]:
        raise PolicyError("Candidate exceeds configured size limit")
    if candidate != bundle.get("candidate"):
        raise PolicyError("Embedded candidate object does not match candidate_raw_base64")
    receipt, _ = load_json_from_object(bundle.get("approval_receipt"), policy["maximum_receipt_bytes"])
    evidence = bundle.get("github_ci_evidence")
    if not isinstance(evidence, dict):
        raise PolicyError("Missing external GitHub CI evidence")
    plan, paths, contents = validate_candidate(candidate, candidate_raw, policy)
    fingerprint = verify_receipt(candidate, candidate_raw, receipt, public_key_path, policy)
    ci = verify_github_evidence(evidence, policy, token, paths, contents, plan, candidate["unified_diff"])
    return {
        "schema": "ghost.policy.review-result.v1",
        "status": "valid_for_human_review",
        "candidate_id": candidate["candidate_id"],
        "policy_version": policy["policy_version"],
        "approval_key_fingerprint": fingerprint,
        "external_ci": ci,
        "promotion_authorized": False,
        "automatic_actions_performed": [],
        "next_step": "independent_human_review"
    }


def load_json_from_object(value: object, maximum: int) -> tuple[dict, bytes]:
    if not isinstance(value, dict):
        raise PolicyError("Evidence bundle must embed candidate and receipt JSON objects")
    raw = canonical(value) + b"\n"
    if len(raw) > maximum:
        raise PolicyError("Embedded evidence object exceeds configured size limit")
    return value, raw


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Independent, read-only Ghost policy review")
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--policy", default="policy/policy.json")
    parser.add_argument("--public-key", required=True)
    parser.add_argument("--token-env", default="GHOST_POLICY_SOURCE_READ_TOKEN")
    args = parser.parse_args(argv)
    token = os.environ.get(args.token_env)
    if not token:
        print(json.dumps({"status": "denied", "reason": "missing_read_only_source_token"}))
        return 2
    try:
        result = verify_bundle(args.bundle, args.policy, args.public_key, token)
        print(json.dumps(result, sort_keys=True, indent=2))
        return 0
    except Exception as exc:
        print(json.dumps({"status": "denied", "reason": str(exc)}, sort_keys=True))
        return 3


if __name__ == "__main__":
    sys.exit(main())
