"""Tests for the candidate-accuracy lints in validate-rule.py (AndroDR pipeline
candidate-accuracy spec, 2026-06-10): retired-ID registry, device-posture
severity cap, lone-exploited-CVE rejection, plus a regression sweep over all
existing rules. Since AndroDR #268, also the dead-rule gates: the
field-vs-taxonomy lint, selection-shape and value-list checks, the device
condition grammar, and the fail-closed taxonomy load.

Run:
    python3 -m pytest validation/test_validate_rule_lints.py -v
"""
import copy
import pathlib
import re
import shutil
import subprocess
import sys

import yaml

THIS_DIR = pathlib.Path(__file__).parent
REPO = THIS_DIR.parent
SCRIPT = THIS_DIR / "validate-rule.py"

# A known-good production posture rule is the mutation baseline — guarantees
# the unmodified parts always satisfy the schema.
BASE = yaml.safe_load(
    (REPO / "device_auditor" / "androdr_044_stale_patch.yml").read_text()
)


def run_validator_on(tmp_path, rule: dict):
    p = tmp_path / "rule.yml"
    p.write_text(yaml.safe_dump(rule, sort_keys=False))
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(p)],
        capture_output=True, text=True,
    )


def make_rule(**overrides) -> dict:
    rule = copy.deepcopy(BASE)
    rule.update(overrides)
    return rule


# A known-good production app_scanner incident rule (delivered, allowlisted
# for from_trusted_store + is_known_oem_app) — mutation baseline for the
# #275 ioc_lookup-registration and B5 judgment-field-deprecation lints.
APP_BASE = yaml.safe_load(
    (REPO / "app_scanner" / "androdr_010_sideloaded_app.yml").read_text()
)


def make_app_rule(**overrides) -> dict:
    rule = copy.deepcopy(APP_BASE)
    rule.update(overrides)
    return rule


# ---------- retired-ID registry ----------

def test_retired_id_rejected(tmp_path):
    result = run_validator_on(tmp_path, make_rule(id="androdr-084"))
    assert result.returncode == 1
    assert "retired" in result.stderr


def test_fresh_id_accepted(tmp_path):
    result = run_validator_on(tmp_path, make_rule(id="androdr-200"))
    assert result.returncode == 0, result.stderr


def test_registry_file_exists_and_seeded():
    registry = THIS_DIR / "retired-rule-ids.txt"
    assert registry.exists()
    ids = {
        line.strip()
        for line in registry.read_text().splitlines()
        if line.strip() and not line.startswith("#")
    }
    # entries may carry trailing comments; strip them like the loader does
    ids = {entry.split("#")[0].strip() for entry in ids}
    assert "androdr-084" in ids


# ---------- device-posture severity cap ----------

def test_posture_rule_at_high_rejected(tmp_path):
    result = run_validator_on(tmp_path, make_rule(level="high"))
    assert result.returncode == 1
    assert "SeverityCapPolicy" in result.stderr


def test_posture_rule_at_critical_rejected(tmp_path):
    result = run_validator_on(tmp_path, make_rule(level="critical"))
    assert result.returncode == 1


def test_posture_rule_at_medium_accepted(tmp_path):
    result = run_validator_on(tmp_path, make_rule(level="medium"))
    assert result.returncode == 0, result.stderr


def test_posture_cap_keys_on_top_level_category(tmp_path):
    # display.category app_risk but top-level category device_posture -> capped
    # (SeverityCapPolicy.applyCap takes rule.category, the top-level field)
    rule = make_rule(level="high")
    rule["display"] = copy.deepcopy(rule["display"])
    rule["display"]["category"] = "app_risk"
    rule["category"] = "device_posture"
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1


def test_incident_rule_displayed_as_posture_uncapped(tmp_path):
    # The androdr-020/030 shape: top-level incident (uncapped at runtime),
    # display.category device_posture (UI grouping only) -> must be ACCEPTED.
    rule = make_rule(level="critical", category="incident")
    rule.pop("report_safe_state", None)
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 0, result.stderr


def test_non_posture_rule_at_high_accepted(tmp_path):
    # category: incident is the uncapped class (schema enum: incident | device_posture)
    rule = make_rule(level="high", category="incident")
    rule.pop("report_safe_state", None)
    rule["display"] = copy.deepcopy(rule["display"])
    rule["display"]["category"] = "app_risk"
    rule["display"].pop("safe_title", None)
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 0, result.stderr


# ---------- lone-exploited-CVE rejection ----------

def _cve_rule(cves):
    rule = make_rule()
    rule["detection"] = {
        "selection": {"unpatched_cve_id|contains": cves},
        "condition": "selection",
    }
    return rule


def test_single_cve_list_rejected(tmp_path):
    result = run_validator_on(tmp_path, _cve_rule(["CVE-2026-12345"]))
    assert result.returncode == 1
    assert "androdr-047" in result.stderr


def test_single_cve_string_rejected(tmp_path):
    result = run_validator_on(tmp_path, _cve_rule("CVE-2026-12345"))
    assert result.returncode == 1


def test_cve_set_accepted(tmp_path):
    result = run_validator_on(
        tmp_path, _cve_rule(["CVE-2026-1", "CVE-2026-2", "CVE-2026-3"])
    )
    assert result.returncode == 0, result.stderr


def test_non_cve_posture_rule_unaffected(tmp_path):
    result = run_validator_on(tmp_path, make_rule())
    assert result.returncode == 0, result.stderr


def test_single_cve_plain_equality_rejected(tmp_path):
    # no-modifier form must be caught too
    rule = make_rule()
    rule["detection"] = {
        "selection": {"unpatched_cve_id": "CVE-2026-12345"},
        "condition": "selection",
    }
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "androdr-047" in result.stderr


# ---------- regression: all shipped rules still pass ----------

def test_all_existing_rules_pass_validator():
    rule_files = sorted(REPO.glob("*/androdr_*.yml")) + sorted(
        REPO.glob("staging/*/androdr_*.yml")
    )
    assert len(rule_files) > 30, "rule discovery glob looks broken"
    failures = []
    for p in rule_files:
        result = subprocess.run(
            [sys.executable, str(SCRIPT), str(p)],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            failures.append(f"{p.relative_to(REPO)}:\n{result.stderr}")
    assert not failures, "\n".join(failures)


# ---------- reviewer-found hardening (category enum, empty CVE list, display type) ----------

def test_invalid_category_value_rejected(tmp_path):
    # Case-sensitive bypass: Kotlin lowercases category, so 'Device_Posture'
    # would be capped on-device while sailing past a naive == check.
    result = run_validator_on(tmp_path, make_rule(level="high", category="Device_Posture"))
    assert result.returncode == 1
    assert "Invalid category" in result.stderr


def test_bogus_category_value_rejected(tmp_path):
    result = run_validator_on(tmp_path, make_rule(category="posture"))
    assert result.returncode == 1
    assert "Invalid category" in result.stderr


def test_empty_cve_list_rejected(tmp_path):
    result = run_validator_on(tmp_path, _cve_rule([]))
    assert result.returncode == 1
    assert "vacuous" in result.stderr


def test_non_dict_display_clean_error(tmp_path):
    rule = make_rule()
    rule["display"] = "not-a-mapping"
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "display must be a mapping" in result.stderr
    assert "Traceback" not in result.stderr


# ---------- correlation-rule shape (#175 mirror reconcile) ----------

CORR_BASE = yaml.safe_load(
    (REPO / "correlation" / "androdr_corr_001_install_then_admin.yml").read_text()
)


def make_corr_rule(**overrides) -> dict:
    rule = copy.deepcopy(CORR_BASE)
    rule.update(overrides)
    return rule


def test_valid_correlation_rule_accepted(tmp_path):
    result = run_validator_on(tmp_path, make_corr_rule())
    assert result.returncode == 0, result.stderr


def test_all_repo_correlation_rules_pass():
    for f in sorted((REPO / "correlation").glob("*.yml")):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), str(f)],
            capture_output=True, text=True,
        )
        assert result.returncode == 0, f"{f.name}: {result.stderr}"


def test_correlation_hybrid_with_detection_rejected(tmp_path):
    rule = make_corr_rule()
    rule["detection"] = {"selection": {"x": 1}, "condition": "selection"}
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "must not declare 'detection'" in result.stderr


def test_correlation_unknown_type_rejected(tmp_path):
    rule = make_corr_rule()
    rule["correlation"]["type"] = "sliding_window"
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "Invalid correlation.type" in result.stderr


def test_correlation_empty_rules_list_rejected(tmp_path):
    rule = make_corr_rule()
    rule["correlation"]["rules"] = []
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "non-empty list" in result.stderr


def test_correlation_dangling_reference_rejected(tmp_path):
    rule = make_corr_rule()
    rule["correlation"]["rules"] = ["androdr-atom-package-install", "androdr-atom-nonexistent"]
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "unknown rule ID" in result.stderr


def test_correlation_bad_timespan_rejected(tmp_path):
    rule = make_corr_rule()
    rule["correlation"]["timespan"] = "90 minutes"
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "Invalid correlation.timespan" in result.stderr


def test_correlation_timespan_over_cap_rejected(tmp_path):
    rule = make_corr_rule()
    rule["correlation"]["timespan"] = "91d"
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "90-day cap" in result.stderr


def test_event_count_requires_condition_gte(tmp_path):
    rule = make_corr_rule()
    rule["correlation"]["type"] = "event_count"
    rule["correlation"].pop("condition", None)
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "condition.gte" in result.stderr


def test_correlation_retired_id_rejected(tmp_path):
    result = run_validator_on(tmp_path, make_corr_rule(id="androdr-084"))
    assert result.returncode == 1
    assert "retired" in result.stderr


# ---------- ceremony hardening: reference scope + explicit-null false-passes ----------

def test_correlation_reference_to_staging_id_rejected(tmp_path):
    # androdr-030 exists in staging/ only. On-device, correlation.rules
    # resolve against loaded DETECTION rules; staging is never delivered, and
    # one unresolved reference drops ALL correlation rules at bundle load.
    rule = make_corr_rule()
    rule["correlation"]["rules"] = ["androdr-atom-package-install", "androdr-030"]
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "unknown rule ID" in result.stderr


def test_correlation_reference_to_corr_id_rejected(tmp_path):
    # Corr ids are never detection rules; corr-of-corr cannot resolve on-device.
    rule = make_corr_rule()
    rule["correlation"]["rules"] = ["androdr-corr-002"]
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "unknown rule ID" in result.stderr


def test_correlation_null_group_by_rejected(tmp_path):
    # A dangling 'group-by:' line parses as None; Kotlin containsKey→throw
    # drops the rule on-device, so treating it as absent is a false-pass.
    rule = make_corr_rule()
    rule["correlation"]["group-by"] = None
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "group-by" in result.stderr


def test_correlation_null_display_rejected(tmp_path):
    rule = make_corr_rule()
    rule["display"] = None
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "display must be a mapping" in result.stderr
    assert "Traceback" not in result.stderr


def test_correlation_non_dict_correlation_clean_error(tmp_path):
    rule = make_corr_rule()
    rule["correlation"] = "not-a-mapping"
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "correlation must be a mapping" in result.stderr
    assert "Traceback" not in result.stderr


def test_correlation_unicode_digit_timespan_rejected(tmp_path):
    # Python \d matches Unicode digits, Kotlin's does not — [0-9] keeps the
    # validator no laxer than the on-device parser.
    rule = make_corr_rule()
    rule["correlation"]["timespan"] = "٥d"  # ARABIC-INDIC DIGIT FIVE
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "Invalid correlation.timespan" in result.stderr


# ---------- dead-rule gates (#268): field-vs-taxonomy ----------

def test_unknown_detection_field_rejected(tmp_path):
    rule = make_rule()
    rule["detection"] = {"selection": {"adb_enbaled": True}, "condition": "selection"}
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "Unknown detection field 'adb_enbaled'" in result.stderr
    assert "Valid fields" in result.stderr


def test_unknown_field_with_modifier_rejected(tmp_path):
    rule = make_rule()
    rule["detection"] = {"selection": {"patch_age_dayz|gte": 180}, "condition": "selection"}
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "Unknown detection field 'patch_age_dayz'" in result.stderr


def test_typo_in_negated_filter_rejected(tmp_path):
    # The over-fire direction: a typo'd field inside a not-referenced filter
    # makes the filter never subtract on-device — the rule fires on
    # everything. Pinned as its own case so a future "skip filter
    # selections" optimization of the lint fails loudly.
    rule = make_rule()
    rule["detection"] = {
        "selection": {"adb_enabled": True},
        "filter_known_good": {"is_system_ap": True},
        "condition": "selection and not filter_known_good",
    }
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "Unknown detection field 'is_system_ap'" in result.stderr


def _incident_app_rule(detection):
    # app_scanner-shaped incident rule (BASE is a device_auditor posture
    # rule; same conversion as test_non_posture_rule_at_high_accepted).
    rule = make_rule(category="incident")
    rule.pop("report_safe_state", None)
    rule["display"] = copy.deepcopy(rule["display"])
    rule["display"]["category"] = "app_risk"
    rule["display"].pop("safe_title", None)
    rule["logsource"] = {"product": "androdr", "service": "app_scanner"}
    rule["detection"] = detection
    return rule


def test_valid_fields_with_modifiers_pass(tmp_path):
    # package_ioc_db is a real registered lookup (#275); is_system_app is a
    # raw_fact field — neither collides with the judgment-field (B5) or
    # ioc_lookup-registration lints, keeping this a pure fields/modifiers check.
    rule = _incident_app_rule({
        "selection": {
            "package_name|ioc_lookup": "package_ioc_db",
            "is_system_app": False,
        },
        "filter_known_good": {"package_name|contains": ["com.google."]},
        "condition": "selection and not filter_known_good",
    })
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 0, result.stderr


def test_unknown_service_rejected(tmp_path):
    rule = make_rule()
    rule["logsource"] = {"product": "androdr", "service": "nonexistent_service"}
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "Invalid logsource.service" in result.stderr
    assert "taxonomy" in result.stderr


def test_timeline_atom_rules_pass():
    # timeline/ atoms (no sigma_ prefix in this repo) must pass with the
    # taxonomy's timeline entry — they'd have been the only day-one failures.
    atoms = sorted((REPO / "timeline").glob("androdr_atom_*.yml"))
    assert len(atoms) >= 5, "timeline atom discovery glob looks broken"
    for f in atoms:
        result = subprocess.run(
            [sys.executable, str(SCRIPT), str(f)],
            capture_output=True, text=True,
        )
        assert result.returncode == 0, f"{f.name}: {result.stderr}"


SYNTHETIC_SERVICE = "probe_monitor"


def _synthetic_taxonomy(status: str) -> str:
    """Real taxonomy plus one service pinned to `status`.

    These tests used to point at `network_monitor` because it was "the sole
    non-active (unwired) taxonomy service". It was later flipped to `active`
    and every service is now active, so the rule under test became valid and
    the lint stopped being exercised: two of these tests failed outright and
    `test_non_active_service_allowed_under_staging` passed vacuously. A test
    whose subject is a live data row stops testing when that row changes, so
    the service is synthesised here instead.
    """
    taxonomy = yaml.safe_load((THIS_DIR / "logsource-taxonomy.yml").read_text())
    services = taxonomy["services"] if "services" in taxonomy else taxonomy
    template = copy.deepcopy(services["network_monitor"])
    template["status"] = status
    services[SYNTHETIC_SERVICE] = template
    return yaml.safe_dump(taxonomy, sort_keys=False)


def _synthetic_service_rule():
    rule = make_rule()
    rule["logsource"] = {"product": "androdr", "service": SYNTHETIC_SERVICE}
    rule["detection"] = {
        "selection": {"destination_port|gte": 1},
        "condition": "selection",
    }
    return rule


def _run_with_synthetic_taxonomy(tmp_path, rel_path, status="unwired", rule=None):
    """Run the validator against a sandboxed validation/ whose taxonomy carries
    a service at `status`. rel_path is relative to tmp_path so the staging
    exemption sees the same first path component CI's sweep would."""
    sandbox = tmp_path / "validation"
    shutil.copytree(THIS_DIR, sandbox, ignore=shutil.ignore_patterns(
        "__pycache__", "test-fixtures", "test_*.py"
    ))
    (sandbox / "logsource-taxonomy.yml").write_text(_synthetic_taxonomy(status))

    target = tmp_path / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(yaml.safe_dump(rule or _synthetic_service_rule(), sort_keys=False))
    return subprocess.run(
        [sys.executable, str(sandbox / "validate-rule.py"), rel_path],
        capture_output=True, text=True, cwd=tmp_path,
    )


def test_non_active_service_rejected_outside_staging(tmp_path):
    result = _run_with_synthetic_taxonomy(tmp_path, "app_scanner/rule.yml")
    assert result.returncode == 1, result.stderr
    assert "unwired" in result.stderr
    assert "staging" in result.stderr


def test_non_active_service_allowed_under_staging(tmp_path):
    result = _run_with_synthetic_taxonomy(tmp_path, "staging/rule.yml")
    assert result.returncode == 0, result.stderr


def test_staging_exemption_is_first_path_component_only(tmp_path):
    # app_scanner/staging_foo.yml IS deliverable — a substring match must
    # not grant the exemption (validate-delivery-set.py convention).
    result = _run_with_synthetic_taxonomy(tmp_path, "app_scanner/staging_rule.yml")
    assert result.returncode == 1, result.stderr
    assert "unwired" in result.stderr


def test_active_service_is_accepted_outside_staging(tmp_path):
    # The control: identical rule, identical sandbox, status flipped to active.
    # Without this the three tests above would also pass if the validator
    # rejected everything.
    result = _run_with_synthetic_taxonomy(tmp_path, "app_scanner/rule.yml", status="active")
    assert result.returncode == 0, result.stderr
def test_non_mapping_selection_rejected(tmp_path):
    # Standard SIGMA list-of-maps syntax: silently dropped by the device
    # parser; under `not`, the rule then fires on everything.
    rule = make_rule()
    rule["detection"] = {
        "selection": [{"adb_enabled": True}],
        "condition": "selection",
    }
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "must be a mapping" in result.stderr
    assert "Traceback" not in result.stderr


def test_empty_mapping_selection_rejected(tmp_path):
    rule = make_rule()
    rule["detection"] = {"selection": {}, "condition": "selection"}
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "empty mapping" in result.stderr


def test_empty_value_list_any_field_rejected(tmp_path):
    # The CVE-only vacuous-value error, generalized to every field.
    rule = make_rule()
    rule["detection"] = {"selection": {"adb_enabled": []}, "condition": "selection"}
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "vacuous" in result.stderr


def test_null_value_rejected(tmp_path):
    rule = make_rule()
    rule["detection"] = {"selection": {"adb_enabled": None}, "condition": "selection"}
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "vacuous" in result.stderr


def test_uncompilable_regex_rejected(tmp_path):
    rule = make_rule()
    rule["detection"] = {
        "selection": {"patch_level|re": ["[unclosed"]},
        "condition": "selection",
    }
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "uncompilable regex" in result.stderr


# ---------- dead-rule gates (#268): condition grammar ----------
# Device grammar: ["not"] name (("and"|"or") ["not"] name)* — whitespace
# split (ASCII class only), case-insensitive keywords, NO parentheses.

def _cond_rule(condition, extra_selections=None):
    rule = make_rule()
    detection = {"selection": {"adb_enabled": True}}
    if extra_selections:
        detection.update(extra_selections)
    if condition is not ...:
        detection["condition"] = condition
    rule["detection"] = detection
    return rule


def test_paren_condition_rejected(tmp_path):
    # The evaluator has no paren handling; the validator's old
    # paren-STRIPPING was a false-pass divergence.
    rule = _cond_rule(
        "(selection or filter_x) and not filter_x",
        {"filter_x": {"dev_options_enabled": False}},
    )
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "condition" in result.stderr.lower()


def test_keyword_as_operand_rejected(tmp_path):
    # "not and": the evaluator consumes 'and' as an operand (?: false),
    # not false -> true -> fires on every record.
    result = run_validator_on(tmp_path, _cond_rule("not and"))
    assert result.returncode == 1
    assert "keyword" in result.stderr


def test_dangling_not_rejected(tmp_path):
    result = run_validator_on(tmp_path, _cond_rule("selection and not"))
    assert result.returncode == 1
    assert "dangling 'not'" in result.stderr


def test_trailing_operator_rejected(tmp_path):
    result = run_validator_on(tmp_path, _cond_rule("selection and"))
    assert result.returncode == 1
    assert "dangling operator" in result.stderr


def test_empty_condition_rejected(tmp_path):
    result = run_validator_on(tmp_path, _cond_rule(""))
    assert result.returncode == 1
    assert "empty detection.condition" in result.stderr


def test_missing_condition_defaults_to_selection(tmp_path):
    # Device parser null-coalesces an absent condition to "selection".
    # With a selection of that name: pass. Without: undefined reference.
    result = run_validator_on(tmp_path, _cond_rule(...))
    assert result.returncode == 0, result.stderr

    rule = make_rule()
    rule["detection"] = {"sel_a": {"adb_enabled": True}}
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "undefined selection: selection" in result.stderr


def test_explicit_null_condition_defaults_to_selection(tmp_path):
    result = run_validator_on(tmp_path, _cond_rule(None))
    assert result.returncode == 0, result.stderr


def test_nbsp_condition_rejected(tmp_path):
    # Java \s is ASCII-only; Python's default split is Unicode-aware. An
    # NBSP-joined condition is grammar-valid under a Unicode split but a
    # single unresolvable token on-device -> dead rule.
    rule = _cond_rule(
        "selection\u00a0and\u00a0not\u00a0filter_x",
        {"filter_x": {"dev_options_enabled": False}},
    )
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "undefined selection" in result.stderr


def test_case_insensitive_keywords_accepted(tmp_path):
    # The evaluator lowercases keywords; AND/Not must parse as keywords.
    rule = _cond_rule(
        "selection AND Not filter_x",
        {"filter_x": {"dev_options_enabled": False}},
    )
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 0, result.stderr


# ---------- dead-rule gates (#268): taxonomy fail-closed ----------

def _run_from_copied_script(tmp_path, taxonomy_content=None):
    shutil.copy(SCRIPT, tmp_path / "validate-rule.py")
    shutil.copy(THIS_DIR / "rule-schema.json", tmp_path / "rule-schema.json")
    if taxonomy_content is not None:
        (tmp_path / "logsource-taxonomy.yml").write_text(taxonomy_content)
    p = tmp_path / "rule.yml"
    p.write_text(yaml.safe_dump(make_rule(), sort_keys=False))
    return subprocess.run(
        [sys.executable, str(tmp_path / "validate-rule.py"), str(p)],
        capture_output=True, text=True,
    )


def test_missing_taxonomy_fatal(tmp_path):
    result = _run_from_copied_script(tmp_path)
    assert result.returncode != 0
    assert "taxonomy" in result.stderr
    assert "Traceback" not in result.stderr


def test_corrupt_taxonomy_fatal(tmp_path):
    result = _run_from_copied_script(tmp_path, "services: []\n")
    assert result.returncode != 0
    assert "taxonomy" in result.stderr
    assert "Traceback" not in result.stderr


def test_fieldless_taxonomy_service_fatal(tmp_path):
    result = _run_from_copied_script(
        tmp_path,
        "services:\n  device_auditor:\n    status: active\n    fields: {}\n",
    )
    assert result.returncode != 0
    assert "fields" in result.stderr
    assert "Traceback" not in result.stderr


# ---------- #275: ioc_lookup registration ----------

def test_unregistered_ioc_lookup_rejected(tmp_path):
    rule = make_app_rule(id="androdr-300")
    rule["detection"] = {"selection": {"package_name|ioc_lookup": "no_such_db"}, "condition": "selection"}
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "no_such_db" in result.stderr and "ioc-lookup-definitions" in result.stderr


def test_registered_ioc_lookup_accepted(tmp_path):
    rule = make_app_rule(id="androdr-301")
    rule["detection"] = {"selection": {"package_name|ioc_lookup": "known_good_app_db"}, "condition": "selection"}
    assert run_validator_on(tmp_path, rule).returncode == 0


def test_nameless_ioc_lookup_rejected(tmp_path):
    rule = make_app_rule(id="androdr-304")
    rule["detection"] = {"selection": {"installer|ioc_lookup": None}, "condition": "selection"}
    assert run_validator_on(tmp_path, rule).returncode == 1


# ---------- B5: judgment-field deprecation (delivered vs staging) ----------

def test_new_rule_using_judgment_field_rejected(tmp_path):
    rule = make_app_rule(id="androdr-302")
    rule["detection"] = {"selection": {"from_trusted_store": False}, "condition": "selection"}
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "judgment" in result.stderr and "from_trusted_store" in result.stderr


def test_allowlisted_delivered_rule_accepted(tmp_path):
    assert run_validator_on(tmp_path, copy.deepcopy(APP_BASE)).returncode == 0


def test_modifier_spelled_judgment_field_rejected(tmp_path):
    # A modifier suffix must not smuggle a judgment field past the B5 lint: the
    # lint keys on the BASE field name, not on the literal detection key.
    # The modifier here must be a VALID one (`contains`) — with an invalid
    # spelling the rejection would be double-caused and this test would keep
    # passing even if the judgment lint stopped looking through modifiers.
    rule = make_app_rule(id="androdr-305")
    rule["detection"] = {"selection": {"is_sideloaded|contains": "true"}, "condition": "selection"}
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "judgment" in result.stderr and "is_sideloaded" in result.stderr
    assert "Invalid modifier" not in result.stderr


# ---------- B4: complete kinds + data-driven freeze ----------

def test_every_taxonomy_field_declares_kind():
    tax = yaml.safe_load((THIS_DIR / "logsource-taxonomy.yml").read_text())
    missing = [f"{svc}/{fname}"
               for svc, sdef in tax["services"].items()
               for fname, fdef in sdef["fields"].items()
               if not isinstance(fdef, dict) or fdef.get("kind") not in ("raw_fact", "judgment")]
    assert missing == []


def test_judgment_set_equals_allowlist_keys():
    tax = yaml.safe_load((THIS_DIR / "logsource-taxonomy.yml").read_text())
    marked = {fname for sdef in tax["services"].values()
              for fname, fdef in sdef["fields"].items()
              if isinstance(fdef, dict) and fdef.get("kind") == "judgment"}
    allowed = set(yaml.safe_load((THIS_DIR / "judgment-field-allowlist.yml").read_text())["allowed"])
    assert marked == allowed  # the allowlist keys ARE the frozen set (data, not code)


# ---------- B3: caps single-source with rank comparison ----------

def test_severity_cap_sourced_from_yaml(tmp_path):
    caps = yaml.safe_load((THIS_DIR / "severity-caps.yml").read_text())["caps"]
    assert caps == {"device_posture": "medium"}
    assert run_validator_on(tmp_path, make_rule(id="androdr-303", level="critical")).returncode == 1
    assert run_validator_on(tmp_path, make_rule(id="androdr-306", level="medium")).returncode == 0


# ---------- #317: requested_permissions matching discipline ----------

def test_requested_permissions_exact_equals_accepted(tmp_path):
    rule = make_app_rule(id="androdr-305")
    rule["detection"] = {
        "selection": {"requested_permissions": "android.permission.NEARBY_WIFI_DEVICES"},
        "condition": "selection",
    }
    assert run_validator_on(tmp_path, rule).returncode == 0


def test_requested_permissions_all_combiner_accepted(tmp_path):
    rule = make_app_rule(id="androdr-306")
    rule["detection"] = {
        "selection": {"requested_permissions|all": [
            "android.permission.BLUETOOTH_CONNECT",
            "android.permission.BLUETOOTH_ADVERTISE",
        ]},
        "condition": "selection",
    }
    assert run_validator_on(tmp_path, rule).returncode == 0


def test_requested_permissions_contains_rejected(tmp_path):
    # Substring modifiers false-positive: android.permission.NFC is a substring
    # of android.permission.NFC_TRANSACTION_EVENT.
    rule = make_app_rule(id="androdr-307")
    rule["detection"] = {
        "selection": {"requested_permissions|contains": "android.permission.NFC"},
        "condition": "selection",
    }
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "requested_permissions" in result.stderr and "equals" in result.stderr


def test_requested_permissions_short_name_literal_rejected(tmp_path):
    # The emitter emits verbatim FQN manifest strings; a short name never matches.
    rule = make_app_rule(id="androdr-308")
    rule["detection"] = {
        "selection": {"requested_permissions": "NEARBY_WIFI_DEVICES"},
        "condition": "selection",
    }
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "fully-qualified" in result.stderr


def test_requested_permissions_unknown_aosp_literal_rejected(tmp_path):
    rule = make_app_rule(id="androdr-309")
    rule["detection"] = {
        "selection": {"requested_permissions": "android.permission.NO_SUCH_PERMISSION_XYZ"},
        "condition": "selection",
    }
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "android-permissions.txt" in result.stderr


def test_requested_permissions_vendor_fqn_accepted(tmp_path):
    # Non-AOSP FQNs are legitimate facts (vendor permissions) — allowed verbatim.
    rule = make_app_rule(id="androdr-310")
    rule["detection"] = {
        "selection": {"requested_permissions": "com.samsung.android.permission.EXAMPLE_VENDOR"},
        "condition": "selection",
    }
    assert run_validator_on(tmp_path, rule).returncode == 0


def test_requested_permissions_negated_filter_rejected(tmp_path):
    # Pre-emitter binaries evaluate the matcher false; `not` inverts it to
    # always-true, defeating the exemption — the #136 Phase-2 inversion class.
    rule = make_app_rule(id="androdr-311")
    rule["detection"] = {
        "selection": {"has_accessibility_service": True},
        "filter_relay": {"requested_permissions": "android.permission.NEARBY_WIFI_DEVICES"},
        "condition": "selection and not filter_relay",
    }
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "not" in result.stderr and "over-firing" in result.stderr


def test_requested_permissions_positive_reference_accepted_alongside_negation(tmp_path):
    # Negating an UNRELATED filter must not trip the guard.
    rule = make_app_rule(id="androdr-312")
    rule["detection"] = {
        "selection": {"requested_permissions": "android.permission.NEARBY_WIFI_DEVICES"},
        "filter_known": {"package_name|ioc_lookup": "known_good_app_db"},
        "condition": "selection and not filter_known",
    }
    assert run_validator_on(tmp_path, rule).returncode == 0


# ---------- guidance / level coherence (AndroDR #332) ----------
#
# `display.guidance` is advice text, but its first word reads as an imperative
# severity claim ("UNINSTALL IMMEDIATELY", "REVIEW"). AndroDR's report exporter
# scored that first word as the overall risk while every UI surface used `level`,
# and the two drifted: a medium "REVIEW --" rule printed HIGH, and critical rules
# whose guidance is ordinary prose printed LOW. The report now reads `level`
# only -- but a rule whose advice contradicts its severity is still incoherent to
# the person reading it. This lint keeps the two channels from disagreeing again.
#
# Baseline is a plain IOC rule: it carries no judgment-kind fields and no
# severity cap, so it validates cleanly at every level with a fresh ID.
GUIDANCE_BASE = yaml.safe_load(
    (REPO / "app_scanner" / "androdr_001_package_ioc.yml").read_text()
)


def make_guidance_rule(rule_id: str, level: str, guidance: str | None) -> dict:
    rule = copy.deepcopy(GUIDANCE_BASE)
    rule["id"] = rule_id
    rule["level"] = level
    display = rule.setdefault("display", {})
    if guidance is None:
        display.pop("guidance", None)
    else:
        display["guidance"] = guidance
    return rule


def test_uninstall_immediately_on_a_low_rule_rejected(tmp_path):
    rule = make_guidance_rule("androdr-320", "low", "UNINSTALL IMMEDIATELY -- malware.")
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "guidance" in result.stderr.lower()


def test_review_on_a_critical_rule_rejected(tmp_path):
    rule = make_guidance_rule("androdr-321", "critical", "REVIEW -- check if expected.")
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "guidance" in result.stderr.lower()


def test_uninstall_on_a_medium_rule_rejected(tmp_path):
    rule = make_guidance_rule("androdr-322", "medium", "UNINSTALL -- impersonates an app.")
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "guidance" in result.stderr.lower()


def test_investigate_on_a_low_rule_rejected(tmp_path):
    rule = make_guidance_rule("androdr-323", "low", "INVESTIGATE -- contacted a C2 server.")
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "guidance" in result.stderr.lower()


def test_review_on_a_medium_rule_accepted(tmp_path):
    # androdr-010's own shape -- the most common legitimate pairing.
    rule = make_guidance_rule("androdr-324", "medium", "REVIEW -- sideloaded app.")
    assert run_validator_on(tmp_path, rule).returncode == 0


def test_uninstall_immediately_on_a_critical_rule_accepted(tmp_path):
    rule = make_guidance_rule("androdr-325", "critical", "UNINSTALL IMMEDIATELY -- malware.")
    assert run_validator_on(tmp_path, rule).returncode == 0


def test_investigate_on_a_critical_rule_accepted(tmp_path):
    # androdr-003's shape: critical C2 contact whose advice is to investigate.
    rule = make_guidance_rule("androdr-326", "critical", "INVESTIGATE -- contacted a C2 server.")
    assert run_validator_on(tmp_path, rule).returncode == 0


def test_prose_guidance_is_not_scored(tmp_path):
    # Three quarters of the corpus writes guidance as plain prose. That is
    # allowed -- the lint fires only when the text opens with a severity word.
    rule = make_guidance_rule(
        "androdr-327", "critical",
        "This app declares a service component matching MoYu Group's naming.",
    )
    assert run_validator_on(tmp_path, rule).returncode == 0


def test_absent_guidance_is_accepted(tmp_path):
    rule = make_guidance_rule("androdr-328", "high", None)
    assert run_validator_on(tmp_path, rule).returncode == 0


def test_guidance_keyword_match_is_case_insensitive(tmp_path):
    rule = make_guidance_rule("androdr-329", "low", "Uninstall immediately -- malware.")
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "guidance" in result.stderr.lower()


def test_every_shipped_rule_satisfies_guidance_level_coherence():
    """Regression sweep: the lint must not fire on anything already delivered."""
    offenders = []
    for path in sorted(REPO.rglob("androdr_*.yml")):
        if "staging" in path.parts or "test-fixtures" in path.parts:
            continue
        rule = yaml.safe_load(path.read_text())
        if not isinstance(rule, dict):
            continue
        result = subprocess.run(
            [sys.executable, str(SCRIPT), str(path)], capture_output=True, text=True
        )
        if result.returncode != 0 and "guidance" in result.stderr.lower():
            offenders.append(f"{path.name}: {result.stderr.strip()}")
    assert not offenders, "\n".join(offenders)


# ---------- display.category required unless suppress_finding (AndroDR #367) ----------
#
# `display.category` says which SECTION of the report/UI a finding lands in. The
# AndroDR parser used to default an absent value to `device_posture`, so a rule
# that forgot the field filed its findings under "device settings" -- and
# `network` sat in the enum with no renderer anywhere. The parser now rejects
# both; this lint keeps rules-main from shipping what the fleet would drop.
# Atoms declare `display.suppress_finding: true` and produce no findings, so
# they alone may omit the bucket. validate-rule.py hand-rolls its checks (it
# does not run jsonschema), so this must be a lint, not a schema `if/else`.

def make_display_rule(rule_id: str, display):
    rule = copy.deepcopy(GUIDANCE_BASE)
    rule["id"] = rule_id
    if display is None:
        rule.pop("display", None)
    else:
        rule["display"] = display
    return rule


def test_display_category_absent_rejected(tmp_path):
    result = run_validator_on(tmp_path, make_display_rule("androdr-340", {"icon": "warning"}))
    assert result.returncode == 1
    assert "display.category" in result.stderr


def test_display_block_absent_rejected(tmp_path):
    result = run_validator_on(tmp_path, make_display_rule("androdr-341", None))
    assert result.returncode == 1
    assert "display.category" in result.stderr


def test_display_category_unknown_rejected(tmp_path):
    result = run_validator_on(tmp_path, make_display_rule("androdr-342", {"category": "bogus_bucket"}))
    assert result.returncode == 1
    assert "display.category" in result.stderr


def test_display_category_network_rejected(tmp_path):
    # Removed from the enum: no rule ever used it and nothing rendered it.
    result = run_validator_on(tmp_path, make_display_rule("androdr-343", {"category": "network"}))
    assert result.returncode == 1
    assert "display.category" in result.stderr


def test_display_category_app_risk_accepted(tmp_path):
    result = run_validator_on(tmp_path, make_display_rule("androdr-344", {"category": "app_risk"}))
    assert result.returncode == 0, result.stderr


def test_suppressed_rule_may_omit_display_category(tmp_path):
    result = run_validator_on(tmp_path, make_display_rule("androdr-345", {"suppress_finding": True}))
    assert result.returncode == 0, result.stderr


def test_display_lint_allowed_set_comes_from_the_schema():
    # The lint must read the enum from rule-schema.json, not hard-code it, so the
    # two cannot drift (AndroDR's DisplayCategoryCrossCheckTest holds the other end).
    schema = __import__("json").loads((THIS_DIR / "rule-schema.json").read_text())
    enum = schema["properties"]["display"]["properties"]["category"]["enum"]
    assert set(enum) == {"app_risk", "device_posture", "correlation"}, enum
    src = (THIS_DIR / "validate-rule.py").read_text()
    assert '"network"' not in src, "the lint must not carry its own copy of the bucket list"


# ---------- dns_monitor.timestamp negation guard ----------

def _dns_rule(detection):
    rule = make_app_rule(id="androdr-313")
    rule["logsource"] = {"product": "androdr", "service": "dns_monitor"}
    rule["detection"] = detection
    return rule


def test_dns_timestamp_negated_filter_rejected(tmp_path):
    rule = _dns_rule({
        "selection": {"is_blocked": False},
        "filter_recent": {"timestamp|gte": 1700000000000},
        "condition": "selection and not filter_recent",
    })
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "dns_monitor timestamp" in result.stderr and "over-firing" in result.stderr


def test_dns_timestamp_positive_reference_accepted(tmp_path):
    rule = _dns_rule({
        "selection": {"is_blocked": False, "timestamp|gte": 1700000000000},
        "condition": "selection",
    })
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 0, result.stderr


# ---------- generalised positive_only / optional negation guard (telemetry store, spec §4.2) ----------

import importlib.util  # noqa: E402

import pytest  # noqa: E402


def _load_validator():
    spec = importlib.util.spec_from_file_location("validate_rule_mod", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# (service, field, selection value) — every field old binaries lack.
_POSITIVE_ONLY_CASES = [
    ("dns_monitor", "timestamp|gte", 1700000000000),
    ("dns_monitor", "resolved_ips|contains", "1.2.3.4"),
    ("file_scanner", "accessible", True),
    ("appops_audit", "event_time_ms|gt", 0),
    ("battery_daily", "timestamp|gt", 0),
    ("battery_daily", "timestamp_precision", "day"),
    ("db_info", "db_path|contains", "mmssms.db"),
    ("db_info", "recent_query_count|gt", 5),
    ("app_scanner", "requested_permissions", "android.permission.NEARBY_WIFI_DEVICES"),
    ("app_scanner", "has_boot_receiver", True),
]


@pytest.mark.parametrize("service,field,value", _POSITIVE_ONLY_CASES)
def test_every_positive_only_field_rejected_under_not(tmp_path, service, field, value):
    rule = make_app_rule(id="androdr-314")
    rule["logsource"] = {"product": "androdr", "service": service}
    rule["detection"] = {
        "selection": {"package_name": "com.example"},
        "filter_x": {field: value},
        "condition": "selection and not filter_x",
    }
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "referenced under 'not'" in result.stderr and "over-firing" in result.stderr


def test_taxonomy_flags_cover_the_spec_list():
    mod = _load_validator()
    tax = mod.load_taxonomy(REPO / "validation" / "logsource-taxonomy.yml")
    for service, field, _ in _POSITIVE_ONLY_CASES:
        assert field.split("|")[0] in mod.positive_only_fields(tax[service]), (service, field)
    # optional implies positive-only
    assert tax["appops_audit"]["fields"]["event_time_ms"].get("optional") is True


def test_emitter_only_services_have_no_rule_access(tmp_path):
    rule = make_app_rule(id="androdr-315")
    rule["logsource"] = {"product": "androdr", "service": "usage_stats"}
    rule["detection"] = {"selection": {"package_name": "com.example"}, "condition": "selection"}
    result = run_validator_on(tmp_path, rule)
    assert result.returncode == 1
    assert "emitter_only" in result.stderr


@pytest.mark.parametrize("svc", [
    {"event_time_field": "nope"},
    {"time_precision_field": "nope"},
    {"package_field": "nope"},
    {"key_fields": ["nope"]},
    {"key_fields": []},
    {"status": "bogus"},
])
def test_taxonomy_metadata_references_must_resolve(svc):
    base = {"status": "active", "fields": {"a": {"kind": "raw_fact", "type": "string"}}}
    with pytest.raises(SystemExit):
        _load_validator()._check_service_metadata("svc", {**base, **svc})


def test_taxonomy_flag_must_be_boolean():
    with pytest.raises(SystemExit):
        _load_validator()._check_service_metadata(
            "svc", {"fields": {"a": {"kind": "raw_fact", "positive_only": "yes"}}}
        )


def test_taxonomy_time_fields_per_spec():
    tax = _load_validator().load_taxonomy(REPO / "validation" / "logsource-taxonomy.yml")
    assert "event_time_field" not in tax["db_info"]
    assert tax["battery_daily"]["time_precision_field"] == "timestamp_precision"
    expected = {
        "usage_stats": "timestamp", "dns_monitor": "timestamp", "network_monitor": "timestamp",
        "security_log": "timestamp", "appops_audit": "event_time_ms",
        "tombstone_parser": "crash_timestamp", "wakelock_parser": "acquired_at",
        "battery_daily": "timestamp", "package_install_history": "timestamp",
    }
    actual = {s: d["event_time_field"] for s, d in tax.items() if "event_time_field" in d}
    assert actual == expected


# ---------- malformed logsource (AndroDR #418) ----------
# The schema rejects a non-string service, but validate_rule kept going and hit
# `service not in taxonomy` -> TypeError (unhashable list), so the validator
# crashed with a traceback instead of reporting the rule.

def test_non_string_service_is_reported_not_a_crash(tmp_path):
    rule = make_rule(logsource={"product": "androdr", "service": ["device_auditor"]})
    r = run_validator_on(tmp_path, rule)
    assert r.returncode != 0
    assert "Traceback" not in r.stderr, r.stderr
    assert "logsource.service" in (r.stdout + r.stderr)


def test_non_mapping_logsource_is_reported_not_a_crash(tmp_path):
    rule = make_rule(logsource="device_auditor")
    r = run_validator_on(tmp_path, rule)
    assert r.returncode != 0
    assert "Traceback" not in r.stderr, r.stderr
    assert "logsource" in (r.stdout + r.stderr)


# ---------- maintainer notes in user-facing text ----------


@pytest.mark.parametrize("overrides, expected", [
    ({"description": "It flagged six store-installed apps on a clean device (#331)."}, "an issue number"),
    ({"description": "The original receiver_audit shape of this rule."}, "an internal name"),
    ({"description": "Companion to androdr-020."}, "a rule ID"),
    ({"remediation": ["Uninstall the app.", "See #331."]}, "remediation is shown to users"),
    ({"display": {**APP_BASE["display"], "guidance": "REVIEW -- see androdr-012"}}, "display.guidance is shown"),
])
def test_maintainer_notes_in_user_facing_text_are_rejected(tmp_path, overrides, expected):
    r = run_validator_on(tmp_path, make_app_rule(**overrides))
    assert r.returncode == 1
    assert expected in r.stderr


@pytest.mark.parametrize("overrides", [
    {"description": "A file was found at {file_path}."},
    {"description": "Placeholder, see #331.", "enabled": False},
])
def test_placeholders_and_disabled_rules_are_exempt_from_the_wording_check(tmp_path, overrides):
    r = run_validator_on(tmp_path, make_app_rule(**overrides))
    assert "shown to users" not in r.stderr


def test_user_text_baseline_only_lists_rules_that_still_need_a_rewrite():
    # The ratchet: rewriting a rule's text means deleting its baseline line.
    spec = importlib.util.spec_from_file_location("validate_rule", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    delivered = [yaml.safe_load(p.read_text()) for p in REPO.glob("*/androdr_*.yml") if p.parent.name != "staging"]
    offending = {r["id"] for r in delivered if module.check_user_facing_text(r)}
    assert offending == module.load_user_text_baseline(THIS_DIR / "user-text-baseline.txt")


# ---------- Samsung Internet ad blocker exemption ----------


def test_samsung_browser_exemption_is_identical_in_both_rules_and_needs_a_certificate():
    blocks = [
        yaml.safe_load((REPO / "app_scanner" / name).read_text())["detection"]["samsung_browser_adblocker"]
        for name in ("androdr_010_sideloaded_app.yml", "androdr_066_boot_persistence.yml")
    ]
    assert blocks[0] == blocks[1]
    assert set(blocks[0]) == {"installer", "cert_hash"}
    assert all(re.fullmatch(r"[0-9a-f]{64}", h) for h in blocks[0]["cert_hash"])
