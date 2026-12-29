import base64
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from ghost_policy.verify import (
    ALGORITHM, BUNDLE_SCHEMA, CANDIDATE_SCHEMA, PAYLOAD_SCHEMA, RECEIPT_SCHEMA,
    PolicyError, canonical, sha256, validate_candidate, verify_receipt, verify_github_evidence, verify_bundle, validate_policy,
)


class PolicyVerifierTests(unittest.TestCase):
    def setUp(self):
        self.policy = {
            "schema": "ghost.policy.policy.v1",
            "policy_version": "1.0.0",
            "source_repository": "fedezam/prueba-ghost-",
            "source_default_branch": "main",
            "staging_base_branch": "design/ghost-continuity-runner-v1",
            "required_workflow_path": ".github/workflows/ghost-policy-validation.yml",
            "required_workflow_blob_sha": "8488d893e4a6a873c9a3f483111cc4f541adc120",
            "staging_branch_prefix": "fix/ghost-policy-staging/",
            "trusted_signer_fingerprints": [],
            "allowed_path_prefixes": ["tools/ghost_runner_", "tests/test_ghost_runner_", "docs/proofs/"],
            "protected_exact_paths": ["tools/ghost_runner_scheduler.py"],
            "prohibited_actions": ["commit", "push", "merge", "release", "deploy", "permission_change", "canonical_Notion_change"],
            "maximum_candidate_bytes": 8388608,
            "maximum_receipt_bytes": 1048576,
        }
        self.plan = {
            "schema": "ghost.infrastructure.change-plan.v1",
            "plan_id": "plan-test-1",
            "objective": "Test a bounded module change",
            "operations": [{
                "type": "write_file",
                "path": "tools/ghost_runner_example.py",
                "content": "VALUE = 2\n",
                "expected_sha256": None
            }]
        }
        diff = "--- a/tools/ghost_runner_example.py\n+++ b/tools/ghost_runner_example.py\n@@ -0,0 +1 @@\n+VALUE = 2\n"
        self.candidate = {
            "schema": CANDIDATE_SCHEMA,
            "candidate_id": "promotion-12345678-1234-1234-1234-123456789abc",
            "status": "awaiting_human_review",
            "approval_required": True,
            "automatic_actions_performed": [],
            "automatic_actions_prohibited": list(self.policy["prohibited_actions"]),
            "created_at_utc": "2026-12-29T00:00:00Z",
            "required_review": ["Inspect the staged diff", "Confirm tests and policy scope"],
            "plan": self.plan,
            "plan_sha256": sha256(canonical(self.plan)),
            "unified_diff": diff,
            "verification": {
                "status": "passed",
                "snapshot_isolated": True,
                "live_workspace_modified": False,
                "test_exit_code": 0,
                "test_timed_out": False,
                "test_command": ["python", "-m", "unittest"],
                "diff_sha256": sha256(diff.encode()),
                "changed_files": ["tools/ghost_runner_example.py"]
            }
        }
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public = self.key.public_key()
        self.fingerprint = sha256(self.public.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ))
        self.policy["trusted_signer_fingerprints"] = [self.fingerprint]

    def make_receipt(self, candidate=None, raw=None):
        candidate = candidate or self.candidate
        raw = raw if raw is not None else canonical(candidate) + b"\n"
        payload = {
            "schema": PAYLOAD_SCHEMA,
            "decision": "approve",
            "candidate_id": candidate["candidate_id"],
            "candidate_sha256": sha256(raw),
            "plan_sha256": candidate["plan_sha256"],
            "diff_sha256": candidate["verification"]["diff_sha256"],
            "reviewed_at_utc": "2026-12-29T00:00:00Z",
            "human_confirmation": "APPROVE " + candidate["candidate_id"],
            "signer_key_sha256": self.fingerprint
        }
        signature = self.key.sign(
            canonical(payload),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        return {
            "schema": RECEIPT_SCHEMA,
            "algorithm": ALGORITHM,
            "payload": payload,
            "signature_base64": base64.b64encode(signature).decode()
        }

    def test_valid_candidate_and_signature(self):
        raw = canonical(self.candidate) + b"\n"
        validate_candidate(self.candidate, raw, self.policy)
        receipt = self.make_receipt(raw=raw)
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "public.pem"
            pub.write_bytes(self.public.public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            ))
            self.assertEqual(
                verify_receipt(self.candidate, raw, receipt, str(pub), self.policy),
                self.fingerprint
            )

    def test_rejects_untrusted_key(self):
        self.policy["trusted_signer_fingerprints"] = ["0" * 64]
        raw = canonical(self.candidate) + b"\n"
        receipt = self.make_receipt(raw=raw)
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "public.pem"
            pub.write_bytes(self.public.public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            ))
            with self.assertRaisesRegex(PolicyError, "not trusted"):
                verify_receipt(self.candidate, raw, receipt, str(pub), self.policy)

    def test_rejects_altered_candidate_bytes(self):
        raw = canonical(self.candidate) + b"\n"
        receipt = self.make_receipt(raw=raw)
        altered = raw + b" "
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "public.pem"
            pub.write_bytes(self.public.public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            ))
            with self.assertRaisesRegex(PolicyError, "candidate_sha256"):
                verify_receipt(self.candidate, altered, receipt, str(pub), self.policy)

    def test_rejects_protected_path(self):
        self.plan["operations"][0]["path"] = "tools/ghost_runner_scheduler.py"
        self.candidate["plan_sha256"] = sha256(canonical(self.plan))
        with self.assertRaisesRegex(PolicyError, "Protected"):
            validate_candidate(self.candidate, canonical(self.candidate), self.policy)

    def test_rejects_path_traversal(self):
        self.plan["operations"][0]["path"] = "tools/ghost_runner_module/../../secrets.py"
        self.candidate["plan_sha256"] = sha256(canonical(self.plan))
        with self.assertRaisesRegex(PolicyError, "traversal"):
            validate_candidate(self.candidate, canonical(self.candidate), self.policy)

    def test_rejects_changed_file_set_mismatch(self):
        self.candidate["verification"]["changed_files"] = ["tools/ghost_runner_other.py"]
        with self.assertRaisesRegex(PolicyError, "does not match"):
            validate_candidate(self.candidate, canonical(self.candidate), self.policy)

    def test_verifies_exact_github_ci_commit_and_staged_bytes(self):
        commit_sha = "a" * 40
        parent_sha = "b" * 40
        run = {
            "repository": {"full_name": "fedezam/prueba-ghost-"},
            "status": "completed",
            "conclusion": "success",
            "path": ".github/workflows/ghost-policy-validation.yml@refs/heads/fix/ghost-policy-staging/candidate-1",
            "head_sha": commit_sha,
            "head_branch": "fix/ghost-policy-staging/candidate-1",
            "event": "push"
        }
        jobs = {"total_count": 1, "jobs": [{"status": "completed", "conclusion": "success"}]}
        commit = {"parents": [{"sha": parent_sha}], "files": [{"filename": "tools/ghost_runner_example.py"}]}
        content = {
            "type": "file",
            "encoding": "base64",
            "content": base64.b64encode(b"VALUE = 2\n").decode()
        }
        workflow_file = {"type": "file", "sha": self.policy["required_workflow_blob_sha"]}
        base_branch = {"commit": {"sha": parent_sha}}
        with patch("ghost_policy.verify.api_get", side_effect=[
            run, workflow_file, jobs, commit, base_branch, workflow_file, content
        ]), patch("ghost_policy.verify.api_get_optional", return_value=None):
            result = verify_github_evidence(
                {"schema": "ghost.policy.github-ci-evidence.v1", "workflow_run_id": 99,
                 "staging_commit_sha": commit_sha},
                self.policy, "read-only-test-token",
                ["tools/ghost_runner_example.py"],
                {"tools/ghost_runner_example.py": b"VALUE = 2\n"},
                self.plan, self.candidate["unified_diff"]
            )
        self.assertEqual(result["staging_commit_sha"], commit_sha)
        self.assertEqual(result["verified_jobs"], 1)

    def test_rejects_modified_pinned_workflow(self):
        run = {
            "repository": {"full_name": "fedezam/prueba-ghost-"},
            "status": "completed", "conclusion": "success",
            "path": ".github/workflows/ghost-policy-validation.yml",
            "head_sha": "a" * 40, "head_branch": "fix/ghost-policy-staging/candidate-1",
            "event": "push"
        }
        with patch("ghost_policy.verify.api_get", side_effect=[
            run, {"type": "file", "sha": "0" * 40}
        ]):
            with self.assertRaisesRegex(PolicyError, "Default-branch CI workflow blob"):
                verify_github_evidence(
                    {"schema": "ghost.policy.github-ci-evidence.v1", "workflow_run_id": 99,
                     "staging_commit_sha": "a" * 40},
                    self.policy, "read-only-test-token",
                    ["tools/ghost_runner_example.py"],
                    {"tools/ghost_runner_example.py": b"VALUE = 2\n"},
                    self.plan, self.candidate["unified_diff"]
                )

    def test_rejects_staging_commit_not_based_on_current_source_branch(self):
        run = {
            "repository": {"full_name": "fedezam/prueba-ghost-"},
            "status": "completed", "conclusion": "success",
            "path": ".github/workflows/ghost-policy-validation.yml",
            "head_sha": "a" * 40, "head_branch": "fix/ghost-policy-staging/candidate-1",
            "event": "push"
        }
        workflow_file = {"type": "file", "sha": self.policy["required_workflow_blob_sha"]}
        jobs = {"total_count": 1, "jobs": [{"status": "completed", "conclusion": "success"}]}
        commit = {"parents": [{"sha": "b" * 40}], "files": [{"filename": "tools/ghost_runner_example.py"}]}
        stale_base = {"commit": {"sha": "c" * 40}}
        with patch("ghost_policy.verify.api_get", side_effect=[run, workflow_file, jobs, commit, stale_base]):
            with self.assertRaisesRegex(PolicyError, "current policy-pinned source branch head"):
                verify_github_evidence(
                    {"schema": "ghost.policy.github-ci-evidence.v1", "workflow_run_id": 99,
                     "staging_commit_sha": "a" * 40},
                    self.policy, "read-only-test-token",
                    ["tools/ghost_runner_example.py"],
                    {"tools/ghost_runner_example.py": b"VALUE = 2\n"},
                    self.plan, self.candidate["unified_diff"]
                )

    def test_rejects_diff_not_reconstructed_from_staging_commit(self):
        commit_sha = "a" * 40
        parent_sha = "b" * 40
        run = {
            "repository": {"full_name": "fedezam/prueba-ghost-"},
            "status": "completed", "conclusion": "success",
            "path": ".github/workflows/ghost-policy-validation.yml",
            "head_sha": commit_sha, "head_branch": "fix/ghost-policy-staging/candidate-1",
            "event": "push"
        }
        workflow_file = {"type": "file", "sha": self.policy["required_workflow_blob_sha"]}
        jobs = {"total_count": 1, "jobs": [{"status": "completed", "conclusion": "success"}]}
        commit = {"parents": [{"sha": parent_sha}], "files": [{"filename": "tools/ghost_runner_example.py"}]}
        base_branch = {"commit": {"sha": parent_sha}}
        content = {"type": "file", "encoding": "base64",
                   "content": base64.b64encode(b"VALUE = 2\n").decode()}
        with patch("ghost_policy.verify.api_get", side_effect=[
            run, workflow_file, jobs, commit, base_branch, workflow_file, content
        ]), patch("ghost_policy.verify.api_get_optional", return_value=None):
            with self.assertRaisesRegex(PolicyError, "independently reconstructed"):
                verify_github_evidence(
                    {"schema": "ghost.policy.github-ci-evidence.v1", "workflow_run_id": 99,
                     "staging_commit_sha": commit_sha},
                    self.policy, "read-only-test-token",
                    ["tools/ghost_runner_example.py"],
                    {"tools/ghost_runner_example.py": b"VALUE = 2\n"},
                    self.plan, self.candidate["unified_diff"] + "# forged"
                )

    def test_rejects_ci_run_for_different_commit(self):
        run = {
            "repository": {"full_name": "fedezam/prueba-ghost-"},
            "status": "completed", "conclusion": "success",
            "path": ".github/workflows/ghost-policy-validation.yml",
            "head_sha": "c" * 40, "head_branch": "fix/ghost-policy-staging/candidate-1",
            "event": "push"
        }
        with patch("ghost_policy.verify.api_get", return_value=run):
            with self.assertRaisesRegex(PolicyError, "does not match staging_commit_sha"):
                verify_github_evidence(
                    {"schema": "ghost.policy.github-ci-evidence.v1", "workflow_run_id": 99,
                     "staging_commit_sha": "a" * 40},
                    self.policy, "read-only-test-token",
                    ["tools/ghost_runner_example.py"],
                    {"tools/ghost_runner_example.py": b"VALUE = 2\n"},
                    self.plan, self.candidate["unified_diff"]
                )

    def test_rejects_failed_ci_run(self):
        run = {
            "repository": {"full_name": "fedezam/prueba-ghost-"},
            "status": "completed", "conclusion": "failure",
            "path": ".github/workflows/ghost-policy-validation.yml",
            "head_sha": "a" * 40, "head_branch": "fix/ghost-policy-staging/candidate-1",
            "event": "push"
        }
        with patch("ghost_policy.verify.api_get", return_value=run):
            with self.assertRaisesRegex(PolicyError, "not completed successfully"):
                verify_github_evidence(
                    {"schema": "ghost.policy.github-ci-evidence.v1", "workflow_run_id": 99,
                     "staging_commit_sha": "a" * 40},
                    self.policy, "read-only-test-token",
                    ["tools/ghost_runner_example.py"],
                    {"tools/ghost_runner_example.py": b"VALUE = 2\n"},
                    self.plan, self.candidate["unified_diff"]
                )

    def test_rejects_stale_policy_version(self):
        self.policy["policy_version"] = "0.9.0"
        with self.assertRaisesRegex(PolicyError, "unsupported policy"):
            validate_policy(self.policy)

    def test_bundle_preserves_exact_candidate_file_bytes(self):
        raw = json.dumps(self.candidate, indent=2, sort_keys=True).encode("utf-8") + b"\n"
        receipt = self.make_receipt(raw=raw)
        bundle = {
            "schema": BUNDLE_SCHEMA,
            "candidate": self.candidate,
            "candidate_raw_base64": base64.b64encode(raw).decode(),
            "approval_receipt": receipt,
            "github_ci_evidence": {
                "schema": "ghost.policy.github-ci-evidence.v1",
                "workflow_run_id": 99,
                "staging_commit_sha": "a" * 40
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            policy_path = root / "policy.json"
            policy_path.write_text(json.dumps(self.policy), encoding="utf-8")
            public_path = root / "public.pem"
            public_path.write_bytes(self.public.public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            ))
            bundle_path = root / "bundle.json"
            bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
            with patch("ghost_policy.verify.verify_github_evidence", return_value={"workflow_run_id": 99}):
                result = verify_bundle(str(bundle_path), str(policy_path), str(public_path), "read-only-test-token")
        self.assertEqual(result["status"], "valid_for_human_review")
        self.assertFalse(result["promotion_authorized"])

    def test_rejects_bundle_with_reencoded_candidate_bytes(self):
        raw = json.dumps(self.candidate, indent=2, sort_keys=True).encode("utf-8") + b"\n"
        receipt = self.make_receipt(raw=raw)
        bundle = {
            "schema": BUNDLE_SCHEMA,
            "candidate": self.candidate,
            "candidate_raw_base64": base64.b64encode(canonical(self.candidate) + b"\n").decode(),
            "approval_receipt": receipt,
            "github_ci_evidence": {
                "schema": "ghost.policy.github-ci-evidence.v1",
                "workflow_run_id": 99,
                "staging_commit_sha": "a" * 40
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            policy_path = root / "policy.json"
            policy_path.write_text(json.dumps(self.policy), encoding="utf-8")
            public_path = root / "public.pem"
            public_path.write_bytes(self.public.public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            ))
            bundle_path = root / "bundle.json"
            bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
            with self.assertRaisesRegex(PolicyError, "candidate_sha256"):
                with patch("ghost_policy.verify.verify_github_evidence", return_value={"workflow_run_id": 99}):
                    verify_bundle(str(bundle_path), str(policy_path), str(public_path), "read-only-test-token")

    def test_rejects_missing_trusted_key_policy(self):
        self.policy["trusted_signer_fingerprints"] = []
        with self.assertRaisesRegex(PolicyError, "fail-closed"):
            from ghost_policy.verify import validate_policy
            validate_policy(self.policy)


if __name__ == "__main__":
    unittest.main()
