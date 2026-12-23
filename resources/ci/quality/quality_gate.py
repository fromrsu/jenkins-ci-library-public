#!/usr/bin/env python3

import argparse
import copy
import hashlib
import json
import math
import re
from collections import Counter
from pathlib import Path


SCHEMA_VERSIONS = {
    "enablement-v1",
    "product-catalog-v1",
    "critical-flows-v1",
    "contracts-v1",
    "ui-acceptance-v1",
    "sprint-test-plan-v1",
    "failure-record-v1",
    "resource-forecast-v1",
    "budget-exception-v1",
    "release-manifest-v1",
    "approval-record-v1",
}
RESULT_STATUSES = {
    "PASS",
    "FAIL",
    "UNVERIFIED",
    "INVALID_EVIDENCE",
    "SKIPPED_DEPENDENCY",
    "TIMEOUT",
    "ABORTED",
}
ENFORCEMENT_LEVELS = {"off", "advisory", "blocking"}
SHA_PATTERN = re.compile(r"^[0-9a-fA-F]{40}$")
HASH_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")


class ContractError(ValueError):
    pass


def canonical_plan_sha256(plan):
    canonical = copy.deepcopy(plan)
    canonical.get("identity", {})["test_plan_sha256"] = None
    canonical.pop("budget_exception", None)
    payload = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _is_human(actor, approver_type=None):
    return approver_type == "human" and isinstance(actor, str) and actor.startswith("human:")


def _identity_errors(identity):
    errors = []
    if not isinstance(identity, dict):
        return ["identity must be an object"]
    for field in ("source_sha", "tested_source_sha", "pipeline_library_sha"):
        if not SHA_PATTERN.fullmatch(str(identity.get(field, ""))):
            errors.append(f"identity.{field} must be an exact commit SHA")
    for field in ("artifact_sha256", "test_plan_sha256"):
        if not HASH_PATTERN.fullmatch(str(identity.get(field, ""))):
            errors.append(f"identity.{field} must be a SHA-256")
    if identity.get("source_sha") != identity.get("tested_source_sha"):
        errors.append("identity.source_sha must match identity.tested_source_sha")
    return errors


def validate_document(document):
    errors = []
    if not isinstance(document, dict):
        return ["document must be an object"]
    schema = document.get("schema_version")
    if schema not in SCHEMA_VERSIONS:
        return [f"unsupported schema_version: {schema}"]
    required = {
        "product-catalog-v1": ("project", "catalog_version", "capabilities"),
        "critical-flows-v1": ("project", "flows"),
        "contracts-v1": ("project", "apis", "mcps", "settings"),
        "ui-acceptance-v1": ("project", "screens"),
        "sprint-test-plan-v1": ("plan_id", "project", "identity", "implementation_author", "budget_owner", "requirements", "cases", "default_enforcement"),
        "failure-record-v1": ("case_id", "status", "expected", "actual", "failed_step", "first_error", "category", "confirmed_root_cause", "evidence", "attempts"),
        "resource-forecast-v1": ("plan_id", "test_plan_sha256", "forecast", "observed_duration", "case_durations", "stage_durations", "budget", "exceeded_dimensions", "case_ids_preserved", "budget_exception_required", "budget_exception"),
        "budget-exception-v1": ("plan_id", "test_plan_sha256", "reason", "forecast", "current_budget", "exceeded_dimensions", "required_cases_removed", "decision"),
        "release-manifest-v1": ("project", "identity", "implementation_author", "summary", "checks", "design_references", "sandbox", "rollback", "approvals"),
        "approval-record-v1": ("kind", "decision", "approved_by", "approver_type", "approved_at", "subject_sha256", "implementation_author", "reference"),
    }
    errors.extend(f"missing required field: {field}" for field in required.get(schema, ()) if field not in document)
    if schema == "enablement-v1":
        errors.extend(_validate_enablement(document))
    elif schema == "sprint-test-plan-v1":
        errors.extend(_identity_errors(document.get("identity")))
        if not document.get("cases"):
            errors.append("cases must not be empty")
        errors.extend(_validate_test_plan(document))
    elif schema == "release-manifest-v1":
        identity = document.get("identity", {})
        errors.extend(_identity_errors(identity))
        errors.extend(_summary_evidence_errors(document.get("summary", {}), identity))
        for approval in document.get("approvals", []):
            errors.extend(_approval_errors(approval, approval.get("kind", "unknown"), identity, document.get("implementation_author")))
    elif schema == "product-catalog-v1" and not document.get("capabilities"):
        errors.append("capabilities must not be empty")
    elif schema == "critical-flows-v1" and not document.get("flows"):
        errors.append("flows must not be empty")
    elif schema == "ui-acceptance-v1":
        if not document.get("screens"):
            errors.append("screens must not be empty")
        for screen in document.get("screens", []):
            reference = screen.get("design_reference", {})
            for field in ("type", "uri", "revision"):
                if not reference.get(field):
                    errors.append(f"screen {screen.get('id')} design_reference.{field} is required")
    elif schema == "failure-record-v1":
        if document.get("status") not in {"FAIL", "TIMEOUT", "ABORTED", "INVALID_EVIDENCE"}:
            errors.append("failure record status is invalid")
        for field in ("first_error", "category", "confirmed_root_cause"):
            if not document.get(field):
                errors.append(f"failure record {field} must not be empty")
        if document.get("status") in {"FAIL", "TIMEOUT", "ABORTED"} and not document.get("evidence"):
            errors.append("failure record evidence must not be empty")
    elif schema == "resource-forecast-v1":
        if document.get("budget_exception_required") and not document.get("budget_exception"):
            errors.append("budget exception is required when forecast exceeds budget")
        if bool(document.get("exceeded_dimensions")) != bool(document.get("budget_exception_required")):
            errors.append("budget_exception_required must match exceeded_dimensions")
    elif schema == "budget-exception-v1":
        errors.extend(_validate_budget_exception(document))
    elif schema == "approval-record-v1":
        if not _is_human(document.get("approved_by"), document.get("approver_type")):
            errors.append("approval requires a human approver")
        if document.get("approved_by") == document.get("implementation_author"):
            errors.append("self-approval is forbidden")
    return errors


def _validate_budget_exception(document):
    errors = []
    if document.get("required_cases_removed"):
        errors.append("mandatory cases must not be removed by a budget exception")
    decision = document.get("decision", {})
    options = decision.get("options", [])
    if len(options) < 2:
        errors.append("budget decision requires at least two options")
    recommendation = decision.get("recommendation", {})
    if not recommendation.get("option_id") or not recommendation.get("rationale"):
        errors.append("budget decision requires a reasoned recommendation")
    if decision.get("status") == "APPROVED":
        if not _is_human(decision.get("decided_by"), decision.get("approver_type")):
            errors.append("approved budget exception requires a human approver")
        if not decision.get("decided_at"):
            errors.append("approved budget exception requires decided_at")
        if decision.get("selected_option_id") not in {option.get("option_id") for option in options}:
            errors.append("approved budget exception requires a valid selected option")
    return errors


def _validate_test_plan(document):
    errors = []
    if document.get("default_enforcement") not in ENFORCEMENT_LEVELS:
        errors.append("default_enforcement is invalid")
    claimed_hash = document.get("identity", {}).get("test_plan_sha256")
    if HASH_PATTERN.fullmatch(str(claimed_hash)) and claimed_hash != canonical_plan_sha256(document):
        errors.append("identity.test_plan_sha256 does not match the canonical test plan")
    requirement_ids = {requirement.get("id") for requirement in document.get("requirements", [])}
    case_ids = [case.get("id") for case in document.get("cases", [])]
    if len(case_ids) != len(set(case_ids)):
        errors.append("case ids must be unique")
    known_cases = set(case_ids)
    for case in document.get("cases", []):
        if not case.get("requirement_ids"):
            errors.append(f"case {case.get('id')} has no requirement traceability")
        for requirement_id in case.get("requirement_ids", []):
            if requirement_id not in requirement_ids:
                errors.append(f"case {case.get('id')} references unknown requirement {requirement_id}")
        for dependency in case.get("depends_on", []):
            if dependency not in known_cases:
                errors.append(f"case {case.get('id')} references unknown dependency {dependency}")
        if case.get("enforcement") not in ENFORCEMENT_LEVELS:
            errors.append(f"case {case.get('id')} has invalid enforcement")
    dependencies = {case.get("id"): case.get("depends_on", []) for case in document.get("cases", [])}
    visiting = set()
    visited = set()

    def visit(case_id):
        if case_id in visiting:
            errors.append(f"dependency cycle includes {case_id}")
            return
        if case_id in visited or case_id not in dependencies:
            return
        visiting.add(case_id)
        for dependency in dependencies[case_id]:
            visit(dependency)
        visiting.remove(case_id)
        visited.add(case_id)

    for case_id in dependencies:
        visit(case_id)
    return errors


def _validate_enablement(document):
    errors = []
    checks = document.get("checks")
    if not isinstance(checks, list) or not checks:
        return ["checks must be a non-empty array"]
    seen = set()
    for index, check in enumerate(checks):
        path = f"checks[{index}]"
        check_id = check.get("id")
        if not check_id or check_id in seen:
            errors.append(f"{path}.id must be non-empty and unique")
        seen.add(check_id)
        enforcement = check.get("enforcement")
        if enforcement not in ENFORCEMENT_LEVELS:
            errors.append(f"{path}.enforcement is invalid")
        if not str(check.get("owner", "")).startswith("human:"):
            errors.append(f"{path}.owner must be a human owner")
        history = check.get("activation_history", [])
        if not isinstance(history, list):
            errors.append(f"{path}.activation_history must be an array")
        if enforcement != "blocking":
            continue
        activation = check.get("activation")
        if not isinstance(activation, dict):
            errors.extend([
                f"{path}.activation.representative_run_ids requires three unique runs",
                f"{path}.activation.approved_by must be a human approver",
                f"{path}.activation.rollback_evidence is required",
            ])
            continue
        run_ids = activation.get("representative_run_ids", [])
        runs = activation.get("representative_runs", [])
        if not isinstance(run_ids, list) or len(set(run_ids)) < 3 or not isinstance(runs, list) or len(runs) < 3:
            errors.append(f"{path}.activation.representative_runs requires three unique representative runs")
        else:
            run_evidence_ids = []
            for run in runs:
                run_evidence_ids.append(run.get("run_id"))
                if run.get("check_id") != check_id or run.get("scope") not in check.get("scope", []):
                    errors.append(f"{path}.activation representative run has wrong check or scope")
                if run.get("status") != "PASS" or not run.get("summary_evidence"):
                    errors.append(f"{path}.activation representative runs must be PASS with summary evidence")
                if run.get("source_sha") != activation.get("source_sha") or run.get("tested_source_sha") != activation.get("source_sha"):
                    errors.append(f"{path}.activation representative run is not bound to the candidate SHA")
            if sorted(run_ids) != sorted(run_evidence_ids):
                errors.append(f"{path}.activation representative_run_ids must match run evidence")
        if not SHA_PATTERN.fullmatch(str(activation.get("source_sha", ""))) or activation.get("tested_source_sha") != activation.get("source_sha"):
            errors.append(f"{path}.activation must identify the exact tested source SHA")
        if not activation.get("implementation_author"):
            errors.append(f"{path}.activation.implementation_author is required")
        if not _is_human(activation.get("approved_by"), activation.get("approver_type")):
            errors.append(f"{path}.activation.approved_by must be a human approver")
        if activation.get("approved_by") == activation.get("implementation_author"):
            errors.append(f"{path}.activation self-approval is forbidden")
        rollback = activation.get("rollback_evidence", {})
        if not isinstance(rollback, dict) or rollback.get("status") != "PASS" or not rollback.get("reference") or rollback.get("from_enforcement") != "blocking" or rollback.get("to_enforcement") != "advisory":
            errors.append(f"{path}.activation.rollback_evidence must prove a retained blocking-to-advisory transition")
        if not activation.get("approved_at") or not check.get("blocking_since"):
            errors.append(f"{path}.activation.approved_at and blocking_since are required")
    return errors


def _budget_execution_errors(plan):
    if not plan.get("resource_budget"):
        return []
    forecast = build_resource_forecast(plan, plan["resource_budget"])
    if not forecast["budget_exception_required"]:
        return []
    exception = plan.get("budget_exception")
    if not exception:
        return ["budget exception is required before execution"]
    errors = validate_document(exception)
    if exception.get("plan_id") != plan.get("plan_id"):
        errors.append("budget exception plan_id does not match")
    if exception.get("test_plan_sha256") != canonical_plan_sha256(plan):
        errors.append("budget exception is not bound to the unchanged test plan")
    if exception.get("forecast") != forecast["forecast"] or exception.get("current_budget") != forecast["budget"]:
        errors.append("budget exception forecast or current budget does not match recomputed forecast")
    if exception.get("exceeded_dimensions") != forecast["exceeded_dimensions"]:
        errors.append("budget exception exceeded dimensions do not match recomputed forecast")
    decision = exception.get("decision", {})
    if decision.get("status") != "APPROVED":
        errors.append("budget exception decision must be APPROVED before execution")
    if decision.get("decided_by") != plan.get("budget_owner"):
        errors.append("budget exception requires the designated budget owner")
    if decision.get("decided_by") == plan.get("implementation_author"):
        errors.append("budget exception self-approval is forbidden")
    return errors


def execute_plan(plan, runner):
    plan_errors = validate_document(plan)
    cases = plan.get("cases") or []
    if not cases:
        plan_errors.append("zero_tests_found")
    if plan_errors:
        results = [_unverified_result(case, "invalid_test_plan") for case in cases]
        return aggregate_results(plan, results, plan_errors=plan_errors)
    budget_errors = _budget_execution_errors(plan)
    if budget_errors:
        results = [_unverified_result(case, "budget_decision_required") for case in cases]
        summary = aggregate_results(plan, results)
        summary["status"] = "FAIL"
        has_blocking_case = plan.get("default_enforcement") == "blocking" or any(case.get("enforcement") == "blocking" for case in cases)
        summary["gate_status"] = "BLOCKED" if has_blocking_case else "ADVISORY_FAIL"
        summary["plan_errors"] = budget_errors
        return summary

    results_by_id = {}
    results = []
    executed = []
    pending = list(cases)
    while pending:
        progressed = False
        for case in list(pending):
            dependencies = case.get("depends_on", [])
            if any(dependency not in results_by_id for dependency in dependencies):
                continue
            pending.remove(case)
            progressed = True
            failed_dependency = next(
                (dependency for dependency in dependencies if results_by_id[dependency]["status"] != "PASS"),
                None,
            )
            if failed_dependency:
                result = {
                    "id": case["id"],
                    "status": "SKIPPED_DEPENDENCY",
                    "reason": f"dependency_not_passed:{failed_dependency}",
                    "expected": case.get("expected"),
                    "actual": None,
                }
            else:
                executed.append(case["id"])
                try:
                    result = copy.deepcopy(runner(case))
                except Exception as error:
                    result = {
                        "id": case["id"],
                        "status": "FAIL",
                        "actual": "runner exception",
                        "first_error": f"{type(error).__name__}: {error}",
                        "category": "EXECUTION_ERROR",
                        "confirmed_root_cause": "UNKNOWN",
                        "evidence": [],
                    }
                result = _validate_runner_result(result, case)
                result["id"] = case["id"]
                result.setdefault("expected", case.get("expected"))
                result.setdefault("actual", None)
            results.append(result)
            results_by_id[case["id"]] = result
        if not progressed:
            for case in pending:
                result = _unverified_result(case, "dependency_cycle_or_missing_dependency")
                results.append(result)
                results_by_id[case["id"]] = result
            break
    summary = aggregate_results(plan, results)
    summary["executed_case_ids"] = executed
    summary["retried_case_ids"] = [result["id"] for result in results if len(result.get("attempts", [])) > 1]
    return summary


def _invalid_test_count(value):
    return isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0


def _validate_runner_result(result, case):
    if not isinstance(result, dict) or not isinstance(result.get("status"), str) or result.get("status") not in RESULT_STATUSES:
        return {
            "id": case["id"],
            "status": "INVALID_EVIDENCE",
            "actual": "invalid runner result",
            "first_error": "runner returned an unsupported result",
            "category": "INVALID_EVIDENCE",
            "confirmed_root_cause": "UNKNOWN",
            "evidence": ["runner result validation"],
        }
    validated = result
    original_status = validated["status"]
    invalid_reason = None
    if original_status == "PASS" and "tests_found" in validated and _invalid_test_count(validated["tests_found"]):
        invalid_reason = "runner discovered zero tests"
    if original_status in {"FAIL", "TIMEOUT", "ABORTED"}:
        if not validated.get("first_error") or not validated.get("category") or not validated.get("evidence"):
            invalid_reason = "failure record requires first_error, category and evidence"
    if invalid_reason:
        return {
            **validated,
            "status": "INVALID_EVIDENCE",
            "original_status": original_status,
            "first_error": validated.get("first_error", invalid_reason),
            "category": "INVALID_EVIDENCE",
            "reason": invalid_reason,
            "confirmed_root_cause": validated.get("confirmed_root_cause", "UNKNOWN"),
            "evidence": validated.get("evidence", []),
        }
    return validated


def _unverified_result(case, reason):
    return {
        "id": case.get("id"),
        "status": "UNVERIFIED",
        "reason": reason,
        "expected": case.get("expected"),
        "actual": None,
    }


def aggregate_results(plan, results, plan_errors=None):
    cases = {case["id"]: case for case in plan.get("cases", [])}
    results = copy.deepcopy(results)
    plan_errors = list(plan_errors or [])
    result_ids = [result.get("id") for result in results]
    expected_ids = [case["id"] for case in plan.get("cases", []) if case.get("enforcement") != "off"]
    missing_ids = [case_id for case_id in expected_ids if case_id not in result_ids]
    unknown_ids = [case_id for case_id in result_ids if case_id not in cases]
    if len(result_ids) != len(set(result_ids)):
        plan_errors.append("duplicate case results")
    if unknown_ids:
        plan_errors.append("unknown case results: " + ", ".join(str(value) for value in unknown_ids))
    if missing_ids:
        plan_errors.append("missing mandatory case results: " + ", ".join(missing_ids))
        for case_id in missing_ids:
            results.append(_unverified_result(cases[case_id], "missing_case_result"))
    for result in results:
        if not isinstance(result.get("status"), str) or result.get("status") not in RESULT_STATUSES:
            result["status"] = "INVALID_EVIDENCE"
            result["reason"] = "invalid result status"
        if result.get("status") == "PASS" and "tests_found" in result and _invalid_test_count(result["tests_found"]):
            result["status"] = "INVALID_EVIDENCE"
            result["original_status"] = "PASS"
            result["reason"] = "zero tests discovered"
    failures = []
    for result in results:
        if result["status"] in {"FAIL", "TIMEOUT", "ABORTED", "INVALID_EVIDENCE"}:
            failures.append({
                "schema_version": "failure-record-v1",
                "case_id": result["id"],
                "status": result["status"],
                "expected": result.get("expected"),
                "actual": result.get("actual"),
                "failed_step": result.get("failed_step", result["id"]),
                "first_error": result.get("first_error", result.get("reason", "UNKNOWN")),
                "category": result.get("category", "UNKNOWN"),
                "confirmed_root_cause": result.get("confirmed_root_cause", "UNKNOWN"),
                "diagnostic_hint": result.get("diagnostic_hint"),
                "evidence": result.get("evidence", []),
                "attempts": result.get("attempts", []),
            })
    statuses = [result["status"] for result in results]
    if plan_errors or not results or "INVALID_EVIDENCE" in statuses:
        status = "INVALID_EVIDENCE"
    elif any(value in statuses for value in ("FAIL", "TIMEOUT", "ABORTED")):
        status = "FAIL"
    elif any(value in statuses for value in ("UNVERIFIED", "SKIPPED_DEPENDENCY")):
        status = "UNVERIFIED"
    else:
        status = "PASS"
    blocked = any(
        result["status"] != "PASS" and cases.get(result["id"], {}).get("enforcement", plan.get("default_enforcement", "advisory")) == "blocking"
        for result in results
    )
    if not results and plan.get("default_enforcement") == "blocking":
        blocked = True
    gate_status = "BLOCKED" if blocked else ("PASS" if status == "PASS" else "ADVISORY_FAIL")
    return {
        "schema_version": "quality-summary-v1",
        "plan_id": plan.get("plan_id"),
        "identity": copy.deepcopy(plan.get("identity")),
        "status": status,
        "gate_status": gate_status,
        "results": results,
        "failures": failures,
        "failure_groups": _failure_groups(failures),
        "counts": dict(Counter(statuses)),
        "planned_case_ids": [case["id"] for case in plan.get("cases", []) if case.get("enforcement") != "off"],
        "planned_mandatory_case_ids": [case["id"] for case in plan.get("cases", []) if case.get("mandatory")],
        "plan_errors": plan_errors,
        "executed_case_ids": [],
        "retried_case_ids": [],
    }


def _failure_groups(failures):
    groups = {}
    for failure in failures:
        signature = f"{failure['category']}:{failure['first_error']}"
        group = groups.setdefault(signature, {"signature": signature, "case_ids": [], "count": 0})
        group["case_ids"].append(failure["case_id"])
        group["count"] += 1
    return list(groups.values())


def _percentile(samples, percentile):
    if not samples:
        return None
    return samples[max(0, math.ceil(percentile * len(samples) / 100) - 1)]


def _duration_record(record_id, samples):
    return {
        "id": record_id,
        "sample_count": len(samples),
        "p50_seconds": _percentile(samples, 50),
        "p95_seconds": _percentile(samples, 95),
        "status": "MEASURED" if samples else "UNVERIFIED",
    }


def build_resource_forecast(plan, budget):
    cases = plan.get("cases", [])
    forecast_values = {
        "wall_seconds": sum(int(case.get("estimated_wall_seconds", 0)) for case in cases),
        "agent_minutes": sum(float(case.get("estimated_agent_minutes", 0)) for case in cases),
        "agents": max((int(case.get("estimated_agents", 1)) for case in cases), default=0),
        "disk_mb": sum(int(case.get("estimated_disk_mb", 0)) for case in cases),
        "manual_minutes": sum(float(case.get("estimated_manual_minutes", 0)) for case in cases),
    }
    samples = sorted(float(sample) for case in cases for sample in case.get("duration_samples_seconds", []))
    observed_duration = _duration_record("overall", samples)
    case_durations = [
        _duration_record(case["id"], sorted(float(sample) for sample in case.get("duration_samples_seconds", [])))
        for case in cases
    ]
    stage_durations = [
        _duration_record(stage_id, sorted(float(sample) for sample in stage_samples))
        for stage_id, stage_samples in plan.get("stage_duration_samples_seconds", {}).items()
    ]
    exceeded = [name for name, value in forecast_values.items() if name in budget and value > budget[name]]
    forecast = {
        "schema_version": "resource-forecast-v1",
        "plan_id": plan.get("plan_id"),
        "test_plan_sha256": canonical_plan_sha256(plan),
        "estimation_method": "conservative_sequential_sum",
        "forecast": forecast_values,
        "observed_duration": observed_duration,
        "case_durations": case_durations,
        "stage_durations": stage_durations,
        "budget": copy.deepcopy(budget),
        "exceeded_dimensions": exceeded,
        "case_ids_preserved": [case["id"] for case in cases],
        "budget_exception_required": bool(exceeded),
        "budget_exception": None,
    }
    if exceeded:
        forecast["budget_exception"] = _new_budget_exception(plan, exceeded, forecast_values, budget)
    return forecast


def _new_budget_exception(plan, exceeded, forecast_values, budget):
    options = [
        {"option_id": "increase_time", "description": "Increase wall-time budget for this candidate", "tradeoff": "Longer feedback and agent occupancy"},
        {"option_id": "add_agents", "description": "Add isolated agent capacity", "tradeoff": "Additional local resources and maintenance"},
        {"option_id": "split_release", "description": "Split the release without deleting required checks", "tradeoff": "More release coordination"},
        {"option_id": "defer_release", "description": "Defer the candidate until capacity is available", "tradeoff": "Delayed delivery"},
    ]
    return {
        "schema_version": "budget-exception-v1",
        "plan_id": plan.get("plan_id"),
        "test_plan_sha256": canonical_plan_sha256(plan),
        "reason": "Forecast exceeds: " + ", ".join(exceeded),
        "forecast": forecast_values,
        "current_budget": copy.deepcopy(budget),
        "exceeded_dimensions": copy.deepcopy(exceeded),
        "required_cases_removed": [],
        "decision": {
            "status": "PENDING",
            "decided_by": "HUMAN_REQUIRED",
            "decided_at": None,
            "selected_option_id": None,
            "options": options,
            "recommendation": {
                "option_id": "increase_time",
                "rationale": "Preserve the mandatory scope first; reassess capacity only if local agent occupancy is unacceptable.",
            },
        },
    }


def decide_budget_exception(exception, decision):
    if not _is_human(decision.get("decided_by"), decision.get("approver_type")):
        raise ContractError("budget exception requires a human decision")
    if decision.get("test_plan_sha256") != exception.get("test_plan_sha256"):
        raise ContractError("budget decision does not match the unchanged test plan")
    option_ids = {option["option_id"] for option in exception["decision"]["options"]}
    if decision.get("selected_option_id") not in option_ids:
        raise ContractError("selected budget option is unknown")
    if not decision.get("decided_at"):
        raise ContractError("budget decision timestamp is required")
    decided = copy.deepcopy(exception)
    decided["decision"].update({
        "status": "APPROVED",
        "decided_by": decision["decided_by"],
        "approver_type": "human",
        "decided_at": decision["decided_at"],
        "selected_option_id": decision["selected_option_id"],
    })
    return decided


def _summary_evidence_errors(summary, identity):
    errors = []
    if summary.get("identity") != identity:
        errors.append("summary identity does not match release identity")
    results = summary.get("results", [])
    if not results:
        errors.append("summary contains no test results")
    result_ids = [result.get("id") for result in results]
    if len(result_ids) != len(set(result_ids)):
        errors.append("summary contains duplicate results")
    planned_ids = summary.get("planned_case_ids", [])
    if not planned_ids:
        errors.append("summary does not identify planned cases")
    missing = [case_id for case_id in planned_ids if case_id not in result_ids]
    if missing:
        errors.append("summary is missing planned results: " + ", ".join(missing))
    unknown = [case_id for case_id in result_ids if case_id not in planned_ids]
    if unknown:
        errors.append("summary contains unknown results: " + ", ".join(str(value) for value in unknown))
    if summary.get("plan_errors"):
        errors.append("summary contains plan or evidence errors")
    for result in results:
        if not isinstance(result.get("status"), str) or result.get("status") not in RESULT_STATUSES:
            result["status"] = "INVALID_EVIDENCE"
            result["reason"] = "invalid result status"
            errors.append("summary contains an invalid result status")
        if result.get("status") == "PASS" and "tests_found" in result and _invalid_test_count(result["tests_found"]):
            errors.append("summary contains a zero-test PASS")
    expected_counts = dict(Counter(result.get("status") for result in results))
    if summary.get("counts") and summary["counts"] != expected_counts:
        errors.append("summary counts are inconsistent with case results")
    if summary.get("status") == "PASS" and any(result.get("status") != "PASS" for result in results):
        errors.append("summary PASS is inconsistent with case results")
    return errors


def _approval_errors(approval, kind, identity, implementation_author):
    errors = []
    prefix = f"{kind} approval"
    for field in ("decision", "approved_by", "approver_type", "approved_at", "subject_sha256", "implementation_author", "reference"):
        if not approval.get(field):
            errors.append(f"{prefix} missing {field}")
    if approval.get("decision") != "APPROVED":
        errors.append(f"{prefix} decision is not APPROVED")
    if not _is_human(approval.get("approved_by"), approval.get("approver_type")):
        errors.append(f"{prefix} requires a human")
    if approval.get("approved_by") == implementation_author:
        errors.append(f"{prefix} self-approval is forbidden")
    if approval.get("implementation_author") != implementation_author:
        errors.append(f"{prefix} implementation author does not match")
    if approval.get("subject_sha256") != identity.get("artifact_sha256"):
        errors.append(f"{prefix} is not bound to the release artifact")
    return errors


def evaluate_release_gate(manifest):
    reasons = []
    identity = manifest.get("identity", {})
    identity_errors = _identity_errors(identity)
    reasons.extend(identity_errors)
    summary = manifest.get("summary", {})
    results = summary.get("results", [])
    summary_errors = _summary_evidence_errors(summary, identity)
    reasons.extend(summary_errors)
    sandbox = manifest.get("sandbox", {})
    if sandbox.get("artifact_sha256") != identity.get("artifact_sha256"):
        reasons.append("sandbox artifact does not match release artifact")
    approvals = manifest.get("approvals", [])
    implementation_author = manifest.get("implementation_author")
    blocking_checks = [check for check in manifest.get("checks", []) if check.get("enforcement") == "blocking"]
    blocking_ids = {check.get("id") for check in blocking_checks}
    for check in blocking_checks:
        check_id = check.get("id")
        if check_id in {"design", "sandbox", "production"}:
            approval = next((item for item in approvals if item.get("kind") == check_id), None)
            if not approval:
                reasons.append(f"missing {check_id} approval")
            else:
                reasons.extend(_approval_errors(approval, check_id, identity, implementation_author))
        elif not any(result.get("id") == check_id and result.get("status") == "PASS" for result in results):
            reasons.append(f"blocking check did not pass: {check_id}")
    if "design" in blocking_ids and not manifest.get("design_references"):
        reasons.append("design gate requires design references")
    if "sandbox" in blocking_ids and sandbox.get("status") != "PASS":
        reasons.append("sandbox gate requires sandbox acceptance")
    if "production" in blocking_ids:
        if summary.get("status") != "PASS" or not results or any(result.get("status") != "PASS" for result in results):
            reasons.append("production requires a complete passing quality summary")
        if sandbox.get("status") != "PASS":
            reasons.append("production requires sandbox acceptance")
        rollback = manifest.get("rollback", {})
        if rollback.get("status") != "READY" or not rollback.get("reference"):
            reasons.append("production requires a ready rollback with evidence reference")
    if reasons and blocking_checks:
        gate_status = "BLOCKED"
    elif summary.get("status") == "PASS" and not identity_errors and not summary_errors:
        gate_status = "PASS"
    else:
        gate_status = "ADVISORY_FAIL"
    status = summary.get("status", "INVALID_EVIDENCE")
    if identity_errors or summary_errors or sandbox.get("artifact_sha256") != identity.get("artifact_sha256"):
        status = "INVALID_EVIDENCE"
    return {
        "schema_version": "release-gate-result-v1",
        "status": status,
        "gate_status": gate_status,
        "reasons": reasons,
        "identity": copy.deepcopy(identity),
    }


def find_undeclared_ui_states(registry):
    return [
        f"{screen.get('id')}/{state.get('id')}"
        for screen in registry.get("screens", [])
        for state in screen.get("states", [])
        if state.get("design_coverage") == "UNDECLARED_UI_STATE"
    ]


def transition_enablement(document, check_id, target_enforcement, evidence, activation=None):
    if target_enforcement not in {"advisory", "blocking"} or not evidence:
        raise ContractError("transition requires advisory/blocking and retained evidence")
    transitioned = copy.deepcopy(document)
    check = next((item for item in transitioned.get("checks", []) if item.get("id") == check_id), None)
    if not check:
        raise ContractError("unknown check for enablement transition")
    check["enforcement"] = target_enforcement
    check["activation"] = copy.deepcopy(activation) if target_enforcement == "blocking" else None
    check["blocking_since"] = activation.get("approved_at", "")[:10] if target_enforcement == "blocking" and activation else None
    check.setdefault("activation_history", []).append({"enforcement": target_enforcement, "evidence": evidence})
    errors = validate_document(transitioned)
    if errors:
        raise ContractError("; ".join(errors))
    return transitioned


def _synthetic_activation(check_id):
    runs = [{
        "run_id": f"run-{index}",
        "check_id": check_id,
        "scope": "synthetic",
        "source_sha": "a" * 40,
        "tested_source_sha": "a" * 40,
        "status": "PASS",
        "summary_evidence": f"evidence/run-{index}/summary.json",
    } for index in range(1, 4)]
    return {
        "source_sha": "a" * 40,
        "tested_source_sha": "a" * 40,
        "representative_run_ids": [run["run_id"] for run in runs],
        "representative_runs": runs,
        "approved_by": "human:owner",
        "approver_type": "human",
        "approved_at": "2026-12-21T00:00:00Z",
        "implementation_author": "human:developer",
        "rollback_evidence": {
            "from_enforcement": "blocking",
            "to_enforcement": "advisory",
            "status": "PASS",
            "reference": "evidence/rollback.json",
        },
    }


def run_synthetic():
    plan = {
        "schema_version": "sprint-test-plan-v1",
        "plan_id": "synthetic-quality-contracts",
        "project": "SYNTHETIC",
        "implementation_author": "human:developer",
        "budget_owner": "human:owner",
        "identity": {
            "source_sha": "a" * 40,
            "tested_source_sha": "a" * 40,
            "pipeline_library_sha": "b" * 40,
            "artifact_sha256": "a" * 64,
            "test_plan_sha256": "b" * 64,
        },
        "requirements": [{"id": "SYNTH-1", "acceptance_criteria": ["Exercise independent quality controls"]}],
        "default_enforcement": "advisory",
        "cases": [
            _synthetic_case("mandatory-pass", []),
            _synthetic_case("ordinary-fail", []),
            _synthetic_case("dependent-case", ["ordinary-fail"]),
            _synthetic_case("independent-pass", []),
            _synthetic_case("long-operation", []),
        ],
    }

    plan["identity"]["test_plan_sha256"] = canonical_plan_sha256(plan)

    def runner(case):
        case_id = case["id"]
        if case_id == "ordinary-fail":
            return {
                "id": case_id,
                "status": "FAIL",
                "actual": "synthetic mismatch",
                "first_error": "assertion: synthetic expected value differs",
                "category": "ASSERTION",
                "confirmed_root_cause": "UNKNOWN",
                "diagnostic_hint": "Synthetic failure for diagnostics validation",
                "evidence": ["evidence/ordinary-fail.json"],
            }
        if case_id == "long-operation":
            return {
                "id": case_id,
                "status": "TIMEOUT",
                "actual": "safety timeout reached",
                "first_error": "synthetic safety timeout",
                "category": "TIMEOUT",
                "confirmed_root_cause": "UNKNOWN",
                "diagnostic_hint": "Use the resource forecast, not silent scope reduction",
                "evidence": ["evidence/long-operation.json"],
            }
        return {"id": case_id, "status": "PASS", "actual": case["expected"], "duration_ms": 1}

    summary = execute_plan(plan, runner)
    forecast = build_resource_forecast(plan, {"wall_seconds": 5, "agent_minutes": 100, "disk_mb": 1000})
    enablement = {
        "schema_version": "enablement-v1",
        "project": "SYNTHETIC",
        "manifest_version": 1,
        "effective_from": "2026-12-21",
        "simulation": True,
        "checks": [{
            "id": "synthetic.rollback",
            "enforcement": "advisory",
            "scope": ["synthetic"],
            "owner": "human:owner",
            "effective_from": "2026-12-21",
            "blocking_since": None,
            "activation": None,
            "activation_history": [],
        }],
    }
    enablement = transition_enablement(enablement, "synthetic.rollback", "advisory", "evidence/advisory.json")
    enablement = transition_enablement(
        enablement, "synthetic.rollback", "blocking", "evidence/blocking-simulation.json",
        activation=_synthetic_activation("synthetic.rollback"),
    )
    enablement = transition_enablement(enablement, "synthetic.rollback", "advisory", "evidence/rollback.json")
    release_manifest = {
        "schema_version": "release-manifest-v1",
        "project": "SYNTHETIC",
        "identity": copy.deepcopy(plan["identity"]),
        "implementation_author": "human:developer",
        "summary": summary,
        "checks": [{"id": "production", "enforcement": "advisory"}],
        "design_references": [],
        "sandbox": {"status": "PASS", "artifact_sha256": plan["identity"]["artifact_sha256"]},
        "rollback": {"status": "READY", "reference": "evidence/rollback.json"},
        "approvals": [{"kind": "production", "approved_by": "human:owner", "approver_type": "human"}],
    }
    release_gate = evaluate_release_gate(release_manifest)
    undeclared = find_undeclared_ui_states({"screens": [{"id": "synthetic", "states": [{"id": "intermediate", "design_coverage": "UNDECLARED_UI_STATE"}]}]})
    pending_plan = copy.deepcopy(plan)
    pending_plan["resource_budget"] = {"wall_seconds": 1}
    pending_plan["identity"]["test_plan_sha256"] = canonical_plan_sha256(pending_plan)
    pending_plan["budget_exception"] = build_resource_forecast(pending_plan, pending_plan["resource_budget"])["budget_exception"]
    pending_summary = execute_plan(pending_plan, lambda case: {"status": "PASS"})
    incomplete_plan = copy.deepcopy(plan)
    incomplete_summary = aggregate_results(incomplete_plan, [{"id": "mandatory-pass", "status": "PASS"}])
    zero_test_summary = execute_plan(plan, lambda case: {"status": "PASS", "tests_found": 0})
    assertions = {
        "ordinary_failure_remains_failure": summary["status"] == "FAIL",
        "advisory_does_not_block": summary["gate_status"] == "ADVISORY_FAIL",
        "independent_pass_executed": "independent-pass" in summary["executed_case_ids"],
        "dependent_case_skipped": summary["results"][2]["status"] == "SKIPPED_DEPENDENCY",
        "timeout_recorded": summary["counts"].get("TIMEOUT") == 1,
        "failure_reasons_recorded": len(summary["failures"]) == 2 and all(item["first_error"] for item in summary["failures"]),
        "budget_decision_block_present": forecast["budget_exception"]["decision"]["status"] == "PENDING" and bool(forecast["budget_exception"]["decision"]["recommendation"].get("rationale")),
        "mandatory_cases_preserved": len(forecast["case_ids_preserved"]) == len(plan["cases"]),
        "rollback_evidence_retained": [item["enforcement"] for item in enablement["checks"][0]["activation_history"]] == ["advisory", "blocking", "advisory"],
        "undeclared_ui_state_visible": undeclared == ["synthetic/intermediate"],
        "release_advisory_failure_visible": release_gate["status"] == "FAIL" and release_gate["gate_status"] == "ADVISORY_FAIL",
        "pending_budget_cannot_execute": pending_summary["status"] == "FAIL" and not pending_summary["executed_case_ids"],
        "incomplete_summary_is_invalid": incomplete_summary["status"] == "INVALID_EVIDENCE",
        "zero_discovered_tests_is_invalid": zero_test_summary["status"] == "INVALID_EVIDENCE",
    }
    validation = {
        "schema_version": "synthetic-validation-v1",
        "status": "PASS" if all(assertions.values()) else "FAIL",
        "checks": [{"id": name, "status": "PASS" if passed else "FAIL"} for name, passed in assertions.items()],
    }
    return {
        "summary": summary,
        "resource_forecast": forecast,
        "enablement": enablement,
        "release_gate": release_gate,
        "validation": validation,
    }


def _synthetic_case(case_id, dependencies):
    return {
        "id": case_id,
        "requirement_ids": ["SYNTH-1"],
        "depends_on": dependencies,
        "mandatory": True,
        "enforcement": "advisory",
        "expected": f"expected {case_id}",
        "estimated_wall_seconds": 10,
        "estimated_agent_minutes": 1,
        "estimated_disk_mb": 10,
    }


def _write_json(path, document):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Local CI quality contracts and evidence validation")
    subparsers = parser.add_subparsers(dest="command", required=True)
    validate_parser = subparsers.add_parser("validate", help="Validate a JSON contract")
    validate_parser.add_argument("document", type=Path)
    synthetic_parser = subparsers.add_parser("synthetic", help="Run the isolated synthetic candidate")
    synthetic_parser.add_argument("--output", type=Path, required=True)
    release_parser = subparsers.add_parser("release-gate", help="Evaluate release evidence without deploying")
    release_parser.add_argument("manifest", type=Path)
    args = parser.parse_args(argv)

    if args.command == "validate":
        document = json.loads(args.document.read_text(encoding="utf-8"))
        errors = validate_document(document)
        print(json.dumps({"status": "PASS" if not errors else "FAIL", "errors": errors}, indent=2))
        return 0 if not errors else 1
    if args.command == "release-gate":
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        result = evaluate_release_gate(manifest)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 2 if result["gate_status"] == "BLOCKED" else 0

    evidence = run_synthetic()
    _write_json(args.output / "summary.json", evidence["summary"])
    _write_json(args.output / "resource-forecast.json", evidence["resource_forecast"])
    _write_json(args.output / "enablement.json", evidence["enablement"])
    _write_json(args.output / "release-gate.json", evidence["release_gate"])
    _write_json(args.output / "validation.json", evidence["validation"])
    for failure in evidence["summary"]["failures"]:
        _write_json(args.output / "failures" / f"{failure['case_id']}.json", failure)
    print(json.dumps(evidence["validation"], indent=2))
    return 0 if evidence["validation"]["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
