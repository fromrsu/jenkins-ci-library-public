import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).parents[1] / "resources" / "ci" / "quality" / "quality_gate.py"
SPEC = importlib.util.spec_from_file_location("quality_gate", MODULE_PATH)
quality_gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(quality_gate)

SHA_A = "a" * 40
SHA_B = "b" * 40
HASH_A = "a" * 64
HASH_B = "b" * 64


def identity():
    return {
        "source_sha": SHA_A,
        "tested_source_sha": SHA_A,
        "pipeline_library_sha": SHA_B,
        "artifact_sha256": HASH_A,
        "test_plan_sha256": HASH_B,
    }


def case(case_id, dependencies=None, enforcement="advisory", mandatory=True):
    return {
        "id": case_id,
        "requirement_ids": ["REQ-1"],
        "depends_on": dependencies or [],
        "mandatory": mandatory,
        "enforcement": enforcement,
        "expected": "expected " + case_id,
        "estimated_wall_seconds": 10,
        "estimated_agent_minutes": 1,
        "estimated_disk_mb": 20,
    }


def plan(cases=None, enforcement="advisory"):
    document = {
        "schema_version": "sprint-test-plan-v1",
        "plan_id": "synthetic-plan",
        "project": "SYNTHETIC",
        "identity": identity(),
        "implementation_author": "human:developer",
        "budget_owner": "human:owner",
        "requirements": [{"id": "REQ-1", "acceptance_criteria": ["works"]}],
        "cases": cases if cases is not None else [case("pass")],
        "default_enforcement": enforcement,
    }
    document["identity"]["test_plan_sha256"] = quality_gate.canonical_plan_sha256(document)
    return document


def passed(case_id):
    return {"id": case_id, "status": "PASS", "actual": "expected " + case_id, "duration_ms": 100}


class QualityGateModuleTest(unittest.TestCase):
    def test_module_exists(self):
        self.assertTrue(MODULE_PATH.is_file(), f"missing module: {MODULE_PATH}")


class EnablementValidationTest(unittest.TestCase):
    def manifest(self):
        return {
            "schema_version": "enablement-v1",
            "project": "SYNTHETIC",
            "manifest_version": 1,
            "effective_from": "2026-12-21",
            "checks": [{
                "id": "synthetic.check",
                "enforcement": "advisory",
                "scope": ["pull_request"],
                "owner": "human:owner",
                "effective_from": "2026-12-21",
                "blocking_since": None,
                "activation": None,
            }],
        }

    def test_advisory_manifest_does_not_require_activation_evidence(self):
        self.assertEqual([], quality_gate.validate_document(self.manifest()))

    def test_blocking_requires_representative_runs_human_approval_and_rollback(self):
        document = self.manifest()
        document["checks"][0]["enforcement"] = "blocking"
        errors = quality_gate.validate_document(document)
        self.assertTrue(any("representative_run_ids" in error for error in errors), errors)
        self.assertTrue(any("approved_by" in error for error in errors), errors)
        self.assertTrue(any("rollback_evidence" in error for error in errors), errors)

    def test_ai_cannot_approve_blocking_activation(self):
        document = self.manifest()
        check = document["checks"][0]
        check.update({
            "enforcement": "blocking",
            "blocking_since": "2026-12-21",
            "activation": {
                "representative_run_ids": ["run-1", "run-2", "run-3"],
                "approved_by": "ai:assistant",
                "approver_type": "ai",
                "approved_at": "2026-12-21T00:00:00Z",
                "rollback_evidence": "evidence/rollback.json",
                "implementation_author": "human:developer",
            },
        })
        errors = quality_gate.validate_document(document)
        self.assertTrue(any("human" in error for error in errors), errors)

    def test_complete_activation_evidence_is_accepted(self):
        document = self.manifest()
        check = document["checks"][0]
        runs = [{
            "run_id": f"run-{index}", "check_id": check["id"], "scope": "pull_request",
            "source_sha": SHA_A, "tested_source_sha": SHA_A, "status": "PASS",
            "summary_evidence": f"evidence/run-{index}/summary.json",
        } for index in range(1, 4)]
        check.update({
            "enforcement": "blocking", "blocking_since": "2026-12-21",
            "activation": {
                "source_sha": SHA_A, "tested_source_sha": SHA_A,
                "representative_run_ids": [run["run_id"] for run in runs],
                "representative_runs": runs,
                "approved_by": "human:owner", "approver_type": "human",
                "approved_at": "2026-12-21T00:00:00Z",
                "implementation_author": "human:developer",
                "rollback_evidence": {
                    "from_enforcement": "blocking", "to_enforcement": "advisory",
                    "status": "PASS", "reference": "evidence/rollback.json",
                },
            },
        })
        self.assertEqual([], quality_gate.validate_document(document))

    def test_rollback_to_advisory_retains_activation_history(self):
        document = self.manifest()
        check = document["checks"][0]
        check["activation_history"] = [
            {"enforcement": "advisory", "evidence": "evidence/run-1.json"},
            {"enforcement": "blocking", "evidence": "evidence/run-2.json"},
            {"enforcement": "advisory", "evidence": "evidence/rollback.json"},
        ]
        self.assertEqual([], quality_gate.validate_document(document))
        self.assertEqual(3, len(document["activation_history"] if "activation_history" in document else check["activation_history"]))


class ExecutionTest(unittest.TestCase):
    def test_independent_case_runs_after_failure_and_dependent_case_is_skipped(self):
        document = plan([
            case("failed"),
            case("dependent", ["failed"]),
            case("independent"),
        ])

        def runner(item):
            if item["id"] == "failed":
                return {
                    "id": "failed",
                    "status": "FAIL",
                    "actual": "different",
                    "first_error": "assertion: expected failed, got different",
                    "category": "ASSERTION",
                    "diagnostic_hint": "inspect value mapping",
                    "confirmed_root_cause": "UNKNOWN",
                    "evidence": ["evidence/failed.log"],
                    "duration_ms": 100,
                }
            return passed(item["id"])

        summary = quality_gate.execute_plan(document, runner)
        self.assertEqual("FAIL", summary["status"])
        self.assertEqual("ADVISORY_FAIL", summary["gate_status"])
        self.assertEqual("SKIPPED_DEPENDENCY", summary["results"][1]["status"])
        self.assertEqual("PASS", summary["results"][2]["status"])
        self.assertEqual(["failed", "independent"], summary["executed_case_ids"])
        failure = summary["failures"][0]
        for field in ("expected", "actual", "first_error", "category", "confirmed_root_cause", "evidence"):
            self.assertIn(field, failure)
        self.assertEqual("UNKNOWN", failure["confirmed_root_cause"])

    def test_blocking_failure_blocks_without_hiding_advisory_failure(self):
        document = plan([case("blocked", enforcement="blocking"), case("advisory")])
        summary = quality_gate.execute_plan(document, lambda item: {
            "id": item["id"], "status": "FAIL", "actual": "bad",
            "expected": item["expected"], "first_error": "boom",
            "category": "ASSERTION", "confirmed_root_cause": "UNKNOWN", "evidence": ["evidence/failure.log"],
        })
        self.assertEqual("FAIL", summary["status"])
        self.assertEqual("BLOCKED", summary["gate_status"])
        self.assertEqual(2, len(summary["failures"]))

    def test_zero_tests_is_invalid_evidence_not_pass(self):
        summary = quality_gate.execute_plan(plan([]), lambda item: passed(item["id"]))
        self.assertEqual("INVALID_EVIDENCE", summary["status"])
        self.assertNotEqual("PASS", summary["gate_status"])

    def test_candidate_identity_mismatch_does_not_execute_cases(self):
        document = plan()
        document["identity"]["tested_source_sha"] = SHA_B
        called = []
        summary = quality_gate.execute_plan(document, lambda item: called.append(item["id"]))
        self.assertEqual("INVALID_EVIDENCE", summary["status"])
        self.assertEqual([], called)

    def test_retry_history_does_not_hide_original_failure(self):
        document = plan()
        summary = quality_gate.execute_plan(document, lambda item: {
            "id": item["id"], "status": "PASS", "actual": item["expected"],
            "attempts": [{"status": "FAIL", "first_error": "original"}, {"status": "PASS"}],
        })
        self.assertEqual("FAIL", summary["results"][0]["attempts"][0]["status"])
        self.assertTrue(summary["retried_case_ids"])


class BudgetTest(unittest.TestCase):
    def test_over_budget_preserves_cases_and_requires_explicit_decision(self):
        document = plan([case("one"), case("two")])
        forecast = quality_gate.build_resource_forecast(document, {
            "wall_seconds": 5, "agent_minutes": 100, "disk_mb": 100,
        })
        self.assertEqual(["one", "two"], [item["id"] for item in document["cases"]])
        self.assertTrue(forecast["budget_exception_required"])
        exception = forecast["budget_exception"]
        plan_hash = document["identity"]["test_plan_sha256"]
        self.assertEqual("PENDING", exception["decision"]["status"])
        self.assertEqual("HUMAN_REQUIRED", exception["decision"]["decided_by"])
        self.assertGreaterEqual(len(exception["decision"]["options"]), 2)
        self.assertIn("option_id", exception["decision"]["recommendation"])
        self.assertIn("rationale", exception["decision"]["recommendation"])
        with self.assertRaises(quality_gate.ContractError):
            quality_gate.decide_budget_exception(exception, {
                "selected_option_id": "increase_time", "decided_by": "ai:assistant",
                "approver_type": "ai", "test_plan_sha256": plan_hash,
            })

    def test_human_budget_decision_is_bound_to_unchanged_plan(self):
        document = plan()
        forecast = quality_gate.build_resource_forecast(document, {"wall_seconds": 1})
        decided = quality_gate.decide_budget_exception(forecast["budget_exception"], {
            "selected_option_id": "increase_time",
            "decided_by": "human:owner",
            "approver_type": "human",
            "decided_at": "2026-12-21T00:00:00Z",
            "test_plan_sha256": document["identity"]["test_plan_sha256"],
        })
        self.assertEqual("APPROVED", decided["decision"]["status"])
        with self.assertRaises(quality_gate.ContractError):
            quality_gate.decide_budget_exception(forecast["budget_exception"], {
                "selected_option_id": "increase_time", "decided_by": "human:owner",
                "approver_type": "human", "test_plan_sha256": HASH_A,
            })


class ReleaseGateTest(unittest.TestCase):
    def manifest(self, enforcement="advisory"):
        summary_plan = plan([case("product")])
        summary = quality_gate.aggregate_results(summary_plan, [passed("product")])
        approvals = []
        for kind, actor in (("sandbox", "human:reviewer"), ("production", "human:owner")):
            approvals.append({
                "kind": kind,
                "decision": "APPROVED",
                "approved_by": actor,
                "approver_type": "human",
                "approved_at": "2026-12-21T00:00:00Z",
                "subject_sha256": HASH_A,
                "implementation_author": "human:developer",
                "reference": f"evidence/{kind}-approval.json",
            })
        return {
            "schema_version": "release-manifest-v1",
            "project": "SYNTHETIC",
            "identity": copy.deepcopy(summary_plan["identity"]),
            "implementation_author": "human:developer",
            "summary": summary,
            "checks": [{"id": "production", "enforcement": enforcement}],
            "design_references": [],
            "sandbox": {"status": "PASS", "artifact_sha256": HASH_A},
            "rollback": {"status": "READY", "reference": "rollback/plan.json"},
            "approvals": approvals,
        }

    def test_advisory_failure_does_not_block_but_remains_failure(self):
        document = self.manifest()
        document["summary"]["status"] = "FAIL"
        document["summary"]["results"][0]["status"] = "FAIL"
        document["summary"]["counts"] = {"FAIL": 1}
        result = quality_gate.evaluate_release_gate(document)
        self.assertEqual("FAIL", result["status"])
        self.assertEqual("ADVISORY_FAIL", result["gate_status"])

    def test_matching_candidate_with_human_approvals_passes_blocking_gate(self):
        result = quality_gate.evaluate_release_gate(self.manifest("blocking"))
        self.assertEqual("PASS", result["status"])
        self.assertEqual("PASS", result["gate_status"])

    def test_blocking_rejects_self_approval_and_artifact_mismatch(self):
        document = self.manifest("blocking")
        document["approvals"][1]["approved_by"] = "human:developer"
        document["sandbox"]["artifact_sha256"] = HASH_B
        result = quality_gate.evaluate_release_gate(document)
        self.assertEqual("BLOCKED", result["gate_status"])
        self.assertTrue(any("self-approval" in reason for reason in result["reasons"]), result)
        self.assertTrue(any("artifact" in reason for reason in result["reasons"]), result)


class ReviewRegressionTest(unittest.TestCase):
    def test_missing_mandatory_result_is_invalid_evidence(self):
        document = plan([case("one"), case("two")])
        summary = quality_gate.aggregate_results(document, [passed("one")])
        self.assertEqual("INVALID_EVIDENCE", summary["status"])

    def test_zero_discovered_tests_is_invalid_even_when_runner_claims_pass(self):
        summary = quality_gate.execute_plan(plan(), lambda item: {
            "id": item["id"], "status": "PASS", "tests_found": 0,
        })
        self.assertEqual("INVALID_EVIDENCE", summary["status"])

    def test_pending_budget_exception_prevents_execution(self):
        document = plan()
        document["resource_budget"] = {"wall_seconds": 1}
        document["identity"]["test_plan_sha256"] = quality_gate.canonical_plan_sha256(document)
        forecast = quality_gate.build_resource_forecast(document, document["resource_budget"])
        document["budget_exception"] = forecast["budget_exception"]
        called = []
        summary = quality_gate.execute_plan(document, lambda item: called.append(item["id"]))
        self.assertEqual("FAIL", summary["status"])
        self.assertEqual([], called)
        self.assertTrue(any("budget" in error for error in summary["plan_errors"]))

    def test_rejected_or_mismatched_blocking_release_evidence_is_rejected(self):
        document = ReleaseGateTest().manifest("blocking")
        document["approvals"][1]["decision"] = "REJECTED"
        document["summary"]["identity"] = copy.deepcopy(document["identity"])
        document["summary"]["identity"]["tested_source_sha"] = SHA_B
        document["rollback"]["reference"] = ""
        result = quality_gate.evaluate_release_gate(document)
        self.assertEqual("BLOCKED", result["gate_status"])
        self.assertTrue(any("REJECTED" in reason or "decision" in reason for reason in result["reasons"]), result)
        self.assertTrue(any("summary identity" in reason for reason in result["reasons"]), result)
        self.assertTrue(any("rollback" in reason for reason in result["reasons"]), result)

    def test_blocking_sandbox_requires_pass(self):
        document = ReleaseGateTest().manifest()
        document["checks"] = [{"id": "sandbox", "enforcement": "blocking"}]
        document["sandbox"]["status"] = "FAIL"
        result = quality_gate.evaluate_release_gate(document)
        self.assertEqual("BLOCKED", result["gate_status"])

    def test_arbitrary_run_ids_do_not_qualify_blocking_activation(self):
        document = EnablementValidationTest().manifest()
        check = document["checks"][0]
        check.update({
            "enforcement": "blocking", "blocking_since": "2026-12-21",
            "activation": {
                "representative_run_ids": ["1", "2", "3"],
                "approved_by": "human:owner", "approver_type": "human",
                "approved_at": "2026-12-21T00:00:00Z",
                "rollback_evidence": "x",
            },
        })
        errors = quality_gate.validate_document(document)
        self.assertTrue(errors)
        self.assertTrue(any("representative" in error for error in errors), errors)

    def test_failure_without_evidence_is_invalid_not_actionable_pass(self):
        summary = quality_gate.execute_plan(plan(), lambda item: {
            "id": item["id"], "status": "FAIL", "actual": "bad", "first_error": "boom",
            "category": "ASSERTION", "confirmed_root_cause": "UNKNOWN", "evidence": [],
        })
        self.assertEqual("INVALID_EVIDENCE", summary["status"])
        self.assertEqual("FAIL", summary["results"][0]["original_status"])

    def test_duplicate_plan_ids_do_not_execute(self):
        document = plan([case("duplicate"), case("duplicate")])
        called = []
        summary = quality_gate.execute_plan(document, lambda item: called.append(item["id"]))
        self.assertEqual("INVALID_EVIDENCE", summary["status"])
        self.assertEqual([], called)

    def test_resource_forecast_includes_percentiles_agents_and_manual_time(self):
        document = plan([case("one"), case("two")])
        document["cases"][0]["duration_samples_seconds"] = [10, 20, 30]
        document["cases"][0]["estimated_agents"] = 2
        document["cases"][0]["estimated_manual_minutes"] = 5
        forecast = quality_gate.build_resource_forecast(document, {})
        self.assertIn("p50_seconds", forecast["observed_duration"])
        self.assertIn("p95_seconds", forecast["observed_duration"])
        self.assertEqual(2, forecast["forecast"]["agents"])
        self.assertEqual(5, forecast["forecast"]["manual_minutes"])

    def test_advisory_release_cli_has_nonblocking_exit_status(self):
        document = ReleaseGateTest().manifest()
        document["summary"]["status"] = "FAIL"
        document["summary"]["results"][0]["status"] = "FAIL"
        document["summary"]["counts"] = {"FAIL": 1}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "release.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            completed = subprocess.run(
                [sys.executable, str(MODULE_PATH), "release-gate", str(path)],
                capture_output=True, text=True, check=False,
            )
        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertEqual("FAIL", json.loads(completed.stdout)["status"])


class SecondReviewRegressionTest(unittest.TestCase):
    def test_budget_exception_must_match_recomputed_forecast_and_budget(self):
        document = plan()
        document["resource_budget"] = {"wall_seconds": 1}
        document["identity"]["test_plan_sha256"] = quality_gate.canonical_plan_sha256(document)
        exception = quality_gate.build_resource_forecast(document, document["resource_budget"])["budget_exception"]
        exception["forecast"]["wall_seconds"] = 0
        decided = quality_gate.decide_budget_exception(exception, {
            "selected_option_id": "increase_time", "decided_by": "human:owner",
            "approver_type": "human", "decided_at": "2026-12-21T00:00:00Z",
            "test_plan_sha256": document["identity"]["test_plan_sha256"],
        })
        document["budget_exception"] = decided
        summary = quality_gate.execute_plan(document, lambda item: passed(item["id"]))
        self.assertNotEqual("PASS", summary["status"])
        self.assertTrue(any("forecast" in error for error in summary["plan_errors"]), summary)

    def test_incomplete_budget_decision_cannot_authorize_execution(self):
        document = plan()
        document["resource_budget"] = {"wall_seconds": 1}
        document["identity"]["test_plan_sha256"] = quality_gate.canonical_plan_sha256(document)
        document["budget_exception"] = {
            "test_plan_sha256": document["identity"]["test_plan_sha256"],
            "required_cases_removed": [],
            "decision": {"status": "APPROVED", "decided_by": "human:owner", "approver_type": "human"},
        }
        summary = quality_gate.execute_plan(document, lambda item: passed(item["id"]))
        self.assertNotEqual("PASS", summary["status"])

    def test_pending_budget_preserves_blocking_case_enforcement(self):
        document = plan([case("blocking-budget", enforcement="blocking")])
        document["resource_budget"] = {"wall_seconds": 1}
        document["identity"]["test_plan_sha256"] = quality_gate.canonical_plan_sha256(document)
        summary = quality_gate.execute_plan(document, lambda item: passed(item["id"]))
        self.assertEqual("BLOCKED", summary["gate_status"])

    def test_release_rejects_missing_nonmandatory_planned_result(self):
        summary_plan = plan([case("required"), case("optional", mandatory=False)])
        summary = quality_gate.aggregate_results(summary_plan, [passed("required"), passed("optional")])
        document = ReleaseGateTest().manifest("blocking")
        document["summary"] = summary
        document["identity"] = copy.deepcopy(summary["identity"])
        summary["results"] = [passed("required")]
        result = quality_gate.evaluate_release_gate(document)
        self.assertEqual("BLOCKED", result["gate_status"])
        self.assertTrue(any("planned" in reason for reason in result["reasons"]), result)

    def test_validate_document_rejects_nested_contract_violations(self):
        release = ReleaseGateTest().manifest()
        release["approvals"][0]["decision"] = "REJECTED"
        self.assertTrue(quality_gate.validate_document(release))
        failure = {
            "schema_version": "failure-record-v1", "case_id": "bad", "status": "FAIL",
            "expected": "x", "actual": "y", "failed_step": "step",
            "first_error": "", "category": "", "confirmed_root_cause": "UNKNOWN",
            "evidence": [], "attempts": [],
        }
        self.assertTrue(quality_gate.validate_document(failure))
        invalid_plan = plan()
        invalid_plan["default_enforcement"] = "not-a-mode"
        invalid_plan["identity"]["test_plan_sha256"] = quality_gate.canonical_plan_sha256(invalid_plan)
        self.assertTrue(quality_gate.validate_document(invalid_plan))

    def test_forecast_preserves_case_and_stage_percentiles(self):
        document = plan([case("one"), case("two")])
        document["cases"][0]["duration_samples_seconds"] = [10, 20, 30]
        document["stage_duration_samples_seconds"] = {"backend": [40, 50, 60]}
        forecast = quality_gate.build_resource_forecast(document, {})
        self.assertEqual(20, forecast["case_durations"][0]["p50_seconds"])
        self.assertEqual(30, forecast["case_durations"][0]["p95_seconds"])
        self.assertEqual(50, forecast["stage_durations"][0]["p50_seconds"])

    def test_malformed_tests_found_is_invalid_evidence_not_exception(self):
        summary = quality_gate.execute_plan(plan(), lambda item: {"status": "PASS", "tests_found": "0"})
        self.assertEqual("INVALID_EVIDENCE", summary["status"])
        malformed_status = quality_gate.execute_plan(plan(), lambda item: {"status": []})
        self.assertEqual("INVALID_EVIDENCE", malformed_status["status"])

    def test_malformed_release_status_is_normalized_before_counting(self):
        for malformed in ([], {}):
            with self.subTest(malformed=malformed):
                document = ReleaseGateTest().manifest("blocking")
                document["summary"]["results"][0]["status"] = malformed
                errors = quality_gate.validate_document(document)
                self.assertTrue(any("status" in error for error in errors), errors)
                result = quality_gate.evaluate_release_gate(document)
                self.assertEqual("INVALID_EVIDENCE", result["status"])
                self.assertEqual("BLOCKED", result["gate_status"])


class ContractExamplesTest(unittest.TestCase):
    def test_all_examples_are_valid_and_have_matching_json_schemas(self):
        examples = MODULE_PATH.parent / "examples"
        schemas = MODULE_PATH.parent / "schemas"
        expected = {
            "enablement", "product-catalog", "critical-flows", "contracts",
            "ui-acceptance", "sprint-test-plan", "failure-record",
            "resource-forecast", "budget-exception", "release-manifest", "approval-record",
        }
        self.assertEqual(expected, {path.stem for path in examples.glob("*.json")})
        for path in examples.glob("*.json"):
            with self.subTest(example=path.name):
                document = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual([], quality_gate.validate_document(document))
                self.assertTrue((schemas / f"{path.stem}.schema.json").is_file())

    def test_undeclared_ui_state_is_explicitly_reported(self):
        registry = {
            "schema_version": "ui-acceptance-v1",
            "project": "SYNTHETIC",
            "screens": [{
                "id": "task-card",
                "route": "/tasks/1",
                "design_reference": {"type": "image", "uri": "design/task-card.png", "revision": "v1"},
                "states": [
                    {"id": "ready", "kind": "ready", "design_coverage": "COVERED", "required": True},
                    {"id": "save-error", "kind": "error", "design_coverage": "UNDECLARED_UI_STATE", "required": True},
                ],
                "viewports": [{"width": 1280, "height": 720}],
                "flow_ids": ["task-edit"],
                "evidence_required": ["screenshot", "trace"],
            }],
        }
        self.assertEqual(["task-card/save-error"], quality_gate.find_undeclared_ui_states(registry))


class JenkinsAdapterTest(unittest.TestCase):
    def test_adapter_exposes_only_non_deploying_quality_commands(self):
        adapter = MODULE_PATH.parents[3] / "vars" / "ciQuality.groovy"
        self.assertTrue(adapter.is_file(), f"missing adapter: {adapter}")
        source = adapter.read_text(encoding="utf-8")
        for action in ("validate", "synthetic", "release-gate"):
            self.assertIn(action, source)
        self.assertNotIn("deploy", source.lower())


class SyntheticCandidateTest(unittest.TestCase):
    def test_synthetic_candidate_exercises_required_controls(self):
        evidence = quality_gate.run_synthetic()
        self.assertEqual("PASS", evidence["validation"]["status"])
        summary = evidence["summary"]
        self.assertEqual("FAIL", summary["status"])
        self.assertEqual("ADVISORY_FAIL", summary["gate_status"])
        self.assertIn("independent-pass", summary["executed_case_ids"])
        self.assertIn("SKIPPED_DEPENDENCY", summary["counts"])
        self.assertIn("TIMEOUT", summary["counts"])
        self.assertTrue(evidence["resource_forecast"]["budget_exception_required"])
        decision = evidence["resource_forecast"]["budget_exception"]["decision"]
        self.assertIn("options", decision)
        self.assertIn("recommendation", decision)
        history = evidence["enablement"]["checks"][0]["activation_history"]
        self.assertEqual(["advisory", "blocking", "advisory"], [item["enforcement"] for item in history])
        self.assertTrue(all(item["evidence"] for item in history))

    def test_cli_writes_persistent_synthetic_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            completed = subprocess.run(
                [sys.executable, str(MODULE_PATH), "synthetic", "--output", directory],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(0, completed.returncode, completed.stderr)
            for name in ("summary.json", "resource-forecast.json", "enablement.json", "release-gate.json", "validation.json"):
                self.assertTrue((Path(directory) / name).is_file(), name)


if __name__ == "__main__":
    unittest.main()
