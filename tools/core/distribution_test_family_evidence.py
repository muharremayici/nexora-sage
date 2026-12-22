"""Common native journal and runtime-image evidence; no family or file orchestration."""
from __future__ import annotations
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
from tools.core import distribution_test_unit_reuse as reuse


def _sha(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _remaining_evidence(root, payload, parent, paths, remaining):
    if (not isinstance(remaining, dict) or type(remaining.get("returncode")) is not int or remaining["returncode"] != 0):
        raise ValueError("canonical_family_remainder_not_complete")
    if not paths:
        if remaining != {"status": "NOT_REQUIRED", "returncode": 0}:
            raise ValueError("canonical_family_empty_remainder_not_skipped")
        return {}
    if (set(remaining) != {"status", "returncode", "diagnostics"} or remaining["status"] != "EXECUTED"
            or not isinstance(remaining["diagnostics"], dict) or remaining["diagnostics"].get("status") != "FINISHED"):
        raise ValueError("canonical_family_remainder_not_complete")
    from tools.core import distribution_test_execution as execution

    diagnostics = remaining["diagnostics"]
    path = reuse._owned(root, Path(diagnostics.get("path", "")))
    if (path.name != "events.jsonl" or path.parent.parent != root / "output/reports/distribution-test-runs"
            or not re.fullmatch(r"pytest-[0-9a-f]{32}", path.parent.name)):
        raise ValueError("canonical_family_remainder_journal_path_invalid")
    contract = execution.execution_contract(payload)
    limit = contract["diagnostics"]["maximum_line_bytes"]
    with reuse._io(path).open("rb") as stream:
        line = stream.readline(limit + 1)
    if len(line) > limit or not line.endswith(b"\n"):
        raise ValueError("canonical_family_remainder_header_incomplete")
    header = json.loads(line, object_pairs_hook=reuse._unique)
    context = header.get("context") if isinstance(header, dict) else None
    if (not isinstance(context, dict) or context.get("identity") != parent["identity"]
            or context.get("family_parent_context_sha256") != reuse._digest(parent)
            or context.get("test_paths") != sorted(paths)
            or context.get("selection_sha256") != execution.digest(paths) or context.get("collect_only") is not False
            or context.get("diagnostics") != contract["diagnostics"] or "candidate_preflight" in context
            or context.get("authority") != "diagnostic_only_no_cache_release_or_publication_authority"
            or not isinstance(context.get("overlay"), dict)
            or context["overlay"].get("contract_sha256") != execution.digest(contract)):
        raise ValueError("canonical_family_remainder_context_mismatch")
    actual = execution.observe_journal(reuse._io(path), context, 0)
    if actual["status"] != "FINISHED" or any(actual.get(k) != diagnostics.get(k) for k in
            ("journal_sha256", "context_sha256", "terminal", "collection")):
        raise ValueError("canonical_family_remainder_journal_changed")
    return actual["terminal"]["phase_counts"]


def _runtime_digest(value):
    from tools.core.release_test_runtime_inputs import digest
    return digest(value)


RUNTIME_IMAGE_MAX_BYTES = 32 * 1024 * 1024


def _runtime_image_entry(path):
    return reuse._entry(path, maximum_bytes=RUNTIME_IMAGE_MAX_BYTES)


def _runtime_image_reference(root, image):
    from tools.core.release_test_runtime_inputs import validate_image
    validate_image(image)
    path = root / reuse.CACHE / "runtime_images" / (image["image_sha256"] + ".json")
    if reuse._owned(root, path) != path:
        raise ValueError("canonical_runtime_image_path_alias")
    if reuse._io(path).exists():
        existing, _ = _runtime_image_entry(path)
        if reuse._digest(existing) != reuse._digest(image):
            raise ValueError("canonical_runtime_image_collision")
    else:
        reuse._publish(root, path, image)
    return {"path": path.relative_to(root).as_posix(), "sha256": hashlib.sha256(reuse._io(path).read_bytes()).hexdigest(),
            "image_sha256": image["image_sha256"]}


class RuntimeImageValidation:
    """Share strictly validated historical images under one live Windows read lease."""

    def __init__(self, root, current, lease):
        self._root = root
        self._lease = lease
        self._current = current
        self._active = False
        self._images = {}
        self._comparisons = {}
        self._closed = False
        self._references = 0
        self._decodes = 0
        self._compares = 0

    def __enter__(self):
        if self._active or self._closed or os.name != "nt":
            raise ValueError("canonical_runtime_validation_scope_invalid")
        from tools.core.release_test_runtime_inputs import validate_image
        self._snapshot = validate_image(deepcopy(self._current))
        self._active = True
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        from tools.core.release_test_runtime_inputs import validate_image
        try:
            if exc_type is None:
                if validate_image(self._current)["image_sha256"] != self._snapshot["image_sha256"]:
                    raise ValueError("canonical_runtime_validation_current_changed")
                for path, (reference, _) in self._images.items():
                    self._observe(path, reference)
        finally:
            self._images.clear()
            self._comparisons.clear()
            self._active = False
            self._closed = True

    def current(self, root, image):
        if not self._active or root != self._root or image is not self._current:
            raise ValueError("canonical_runtime_validation_scope_invalid")
        return self._snapshot

    def _observe(self, path, reference):
        if reuse._owned(self._root, path) != path:
            raise ValueError("canonical_runtime_reference_path_invalid")
        if self._lease.file_fact(path, RUNTIME_IMAGE_MAX_BYTES)["sha256"] != reference["sha256"]:
            raise ValueError("canonical_runtime_reference_changed")

    def read(self, root, reference):
        if not self._active or root != self._root:
            raise ValueError("canonical_runtime_validation_scope_invalid")
        path = _runtime_image_path(root, reference)
        self._references += 1
        self._observe(path, reference)
        existing = self._images.get(path)
        if existing is not None:
            if existing[0] != reference:
                raise ValueError("canonical_runtime_reference_changed")
            return existing[1]
        image = _checked_runtime_image(path, reference)
        self._decodes += 1
        # The lease still owns evicted files. Bound the number of decoded trees.
        if len(self._images) == 2:
            del self._images[next(iter(self._images))]
        self._images[path] = (dict(reference), image)
        return image

    def compare(self, before, after):
        from tools.core.release_test_runtime_inputs import compare
        if not self._active:
            raise ValueError("canonical_runtime_validation_scope_invalid")
        key = (before["image_sha256"], after["image_sha256"])
        if key not in self._comparisons:
            if len(self._comparisons) == 8:
                del self._comparisons[next(iter(self._comparisons))]
            self._comparisons[key] = compare(before, after)
            self._compares += 1
        return self._comparisons[key]

    def metrics(self):
        return {"historical_references": self._references,
                "historical_images_decoded": self._decodes, "runtime_comparisons": self._compares}


def _runtime_image_path(root, ref):
    if (not isinstance(ref, dict) or set(ref) != {"path", "sha256", "image_sha256"}
            or not isinstance(ref["path"], str) or not _sha(ref["sha256"]) or not _sha(ref["image_sha256"])):
        raise ValueError("canonical_runtime_reference_invalid")
    path = reuse._owned(root, root / ref["path"])
    if path != root / reuse.CACHE / "runtime_images" / (ref["image_sha256"] + ".json"):
        raise ValueError("canonical_runtime_reference_path_invalid")
    return path


def _checked_runtime_image(path, ref):
    from tools.core.release_test_runtime_inputs import validate_image
    value, raw_sha = _runtime_image_entry(path)
    validate_image(value)
    if raw_sha != ref["sha256"] or value["image_sha256"] != ref["image_sha256"]:
        raise ValueError("canonical_runtime_reference_changed")
    return value


def _runtime_binding(root, binding, identity, current, *, validation=None, startup_image_sha256=None):
    from tools.core.release_test_runtime_inputs import compare, validate_image
    if (not isinstance(binding, dict) or set(binding) != {"schema", "before", "after", "comparison"}
            or binding["schema"] != "nexora_sage_canonical_family_runtime_binding_v1"):
        raise ValueError("canonical_runtime_binding_invalid")
    if startup_image_sha256 is not None and current is not None:
        raise ValueError("canonical_runtime_validation_scope_invalid")
    if startup_image_sha256 is None:
        current = validation.current(root, current) if validation is not None else validate_image(current)
    images = []
    for role in ("before", "after"):
        ref = binding[role]
        image = (validation.read(root, ref) if validation is not None
                 else _checked_runtime_image(_runtime_image_path(root, ref), ref))
        images.append(image)
    if startup_image_sha256 is not None:
        current = images[0]
        if current["image_sha256"] != startup_image_sha256:
            raise ValueError("canonical_file_closeout_runtime_foreign")
    compare_images = validation.compare if validation is not None else compare
    expected = compare_images(*images)
    if (expected["status"] != "MATCH" or binding["comparison"] != expected
            or compare_images(images[0], current)["status"] != "MATCH"
            or images[0]["image_sha256"] != identity["runtime_input_image_sha256"]):
        raise ValueError("canonical_runtime_current_inputs_mismatch")
