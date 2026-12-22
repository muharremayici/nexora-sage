"""Finite external explicit-step metadata; no catalog, storage or runtime imports."""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass

VERSION = "external_explicit_scope_v1"
REQUEST_ENV = "CODEMAPS_EXTERNAL_SCOPE_REQUEST"
MAX_REQUEST_BYTES = 4096
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_RUN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_SLUG = re.compile(r"[a-z0-9][a-z0-9_-]{0,119}\Z")
REQUEST_FIELDS = {"version", "run_id", "target_sha256", "selection_sha256", "audit_skipped", "preflight_required"}
PLAN_FIELDS = {"version", "request_sha256", "target_sha256", "plan_sha256", "policy_sha256",
               "closure_sha256", "closure_count", "outputs_sha256", "audit_required", "preflight_required", "step_slug"}


def scope_digest(value) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                    separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest()


def target_digest(canonical_root) -> str:
    # Caller supplies its existing resolved root. Normalization performs no IO.
    return scope_digest(os.path.normcase(os.path.normpath(str(canonical_root))))


def forwarded_selection(args) -> dict:
    values = {key: getattr(args, key, None) for key in
              ("step", "from_step", "projects", "profile", "scope")}
    if any(v is not None and not isinstance(v, str) for v in values.values()):
        raise ValueError("external_scope_selection_type")
    values = {k: v or "" for k, v in values.items()}
    values.update({key: bool(getattr(args, key, False)) for key in
                   ("full", "force", "refresh", "ai_context", "skip_audit")})
    if not values["step"] or values["from_step"] or getattr(args, "list_steps", False):
        raise ValueError("external_scope_requires_one_explicit_step")
    return values


def validate_request(request) -> dict:
    if not isinstance(request, dict) or set(request) != REQUEST_FIELDS:
        raise ValueError("external_scope_request_fields")
    if request["version"] != VERSION or not isinstance(request["run_id"], str) or not _RUN.fullmatch(request["run_id"]):
        raise ValueError("external_scope_request_identity")
    for key in ("target_sha256", "selection_sha256"):
        if not isinstance(request[key], str) or not _HASH.fullmatch(request[key]):
            raise ValueError("external_scope_request_digest")
    if any(type(request[k]) is not bool for k in ("audit_skipped", "preflight_required")):
        raise ValueError("external_scope_request_boolean")
    if len(json.dumps(request).encode("utf-8")) > MAX_REQUEST_BYTES:
        raise ValueError("external_scope_request_size")
    return request


def build_external_scope_request(*, run_id, canonical_root, args, preflight_required=True) -> dict:
    selection = forwarded_selection(args)
    return validate_request({"version": VERSION, "run_id": run_id, "target_sha256": target_digest(canonical_root),
                             "selection_sha256": scope_digest(selection), "audit_skipped": selection["skip_audit"],
                             "preflight_required": preflight_required})


def decode_request(raw: str) -> dict:
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_REQUEST_BYTES:
        raise ValueError("external_scope_request_size")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("external_scope_request_duplicate_key")
            result[key] = value
        return result
    return validate_request(json.loads(raw, object_pairs_hook=unique))


def validate_plan(plan) -> dict:
    if not isinstance(plan, dict) or set(plan) != PLAN_FIELDS or plan.get("version") != VERSION:
        raise ValueError("external_scope_plan_fields")
    for key in PLAN_FIELDS:
        if key.endswith("sha256") and (not isinstance(plan[key], str) or not _HASH.fullmatch(plan[key])):
            raise ValueError("external_scope_plan_digest")
    if type(plan["closure_count"]) is not int or plan["closure_count"] <= 0:
        raise ValueError("external_scope_plan_count")
    if not isinstance(plan["step_slug"], str) or not _SLUG.fullmatch(plan["step_slug"]):
        raise ValueError("external_scope_step_slug")
    if any(type(plan[k]) is not bool for k in ("audit_required", "preflight_required")):
        raise ValueError("external_scope_plan_boolean")
    if scope_digest({k: v for k, v in plan.items() if k != "plan_sha256"}) != plan["plan_sha256"]:
        raise ValueError("external_scope_plan_identity")
    return plan


def scope_event_details(plan, *, stage) -> dict:
    validate_plan(plan)
    if stage not in {"PREPARED", "CONFIRMED"}:
        raise ValueError("external_scope_stage")
    return {"external_scope_stage": stage, **{"external_scope_" + k: v for k, v in plan.items()}}


def project_scope_events(events) -> dict | None:
    """Project only a complete ordered pair; never turn truncated lists into scope."""
    if not events:
        return None
    try:
        if len(events) != 2:
            raise ValueError("external_scope_event_count")
        plans = []
        for event, stage in zip(events, ("PREPARED", "CONFIRMED")):
            row = event.get("details", {})
            if row.get("external_scope_stage") != stage or row.get("phase") != "execution_planned":
                raise ValueError("external_scope_event_order")
            plan = {key: row.get("external_scope_" + key) for key in PLAN_FIELDS}
            plans.append(validate_plan(plan))
        if plans[0] != plans[1]:
            raise ValueError("external_scope_plan_drift")
        return {"status": "CONFIRMED", **plans[1]}
    except (ValueError, TypeError, AttributeError) as exc:
        return {"status": "INVALID", "reason": str(exc) if isinstance(exc, ValueError) else "external_scope_event_shape"}


@dataclass(frozen=True, slots=True)
class ScopePromotionAdmission:
    request_sha256: str
    run_id: str
    target_sha256: str
    shadow_sha256: str
    plan_sha256: str
    audit_required: bool
    preflight_required: bool


def admit_scope_for_promotion(expected_request, primary_status, shadow_payload, shadow_sha256) -> ScopePromotionAdmission:
    request = validate_request(expected_request)
    if not isinstance(shadow_sha256, str) or not _HASH.fullmatch(shadow_sha256):
        raise ValueError("external_scope_shadow_digest")
    for status in (primary_status, shadow_payload):
        if not isinstance(status, dict) or status.get("status") != "PASS" or status.get("run_id") != request["run_id"]:
            raise ValueError("external_scope_exact_terminal_required")
    primary = primary_status.get("external_generation_scope")
    if not isinstance(primary, dict) or primary.get("status") != "CONFIRMED" or primary != shadow_payload.get("external_generation_scope"):
        raise ValueError("external_scope_primary_shadow_mismatch")
    plan = validate_plan({k: v for k, v in primary.items() if k != "status"})
    if (plan["request_sha256"] != scope_digest(request) or plan["target_sha256"] != request["target_sha256"]
            or plan["preflight_required"] != request["preflight_required"]
            or (plan["audit_required"] and request["audit_skipped"])):
        raise ValueError("external_scope_request_plan_mismatch")
    return ScopePromotionAdmission(scope_digest(request), request["run_id"], request["target_sha256"],
                                   shadow_sha256, plan["plan_sha256"], plan["audit_required"], plan["preflight_required"])


def promotion_requirements(request, admission, *, run_id, canonical_root, shadow_sha256) -> tuple[bool, bool]:
    validate_request(request)
    if (type(admission) is not ScopePromotionAdmission or admission.request_sha256 != scope_digest(request)
            or admission.run_id != run_id or request["run_id"] != run_id
            or admission.target_sha256 != target_digest(canonical_root)
            or admission.target_sha256 != request["target_sha256"] or admission.shadow_sha256 != shadow_sha256
            or admission.preflight_required != request["preflight_required"]
            or (admission.audit_required and request["audit_skipped"])):
        raise ValueError("external_scope_promotion_binding")
    return admission.audit_required, admission.preflight_required
