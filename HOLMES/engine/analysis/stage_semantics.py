from __future__ import annotations

from collections import defaultdict
from typing import Any


CONFIRMED_EXFIL_BYTES = 100_000
EXFIL_HEURISTICS = {"external_transfer", "burst_external_transfer"}
CALLBACK_HEURISTICS = {
    "transfer_external_connect",
    "shell_external_connect",
    "rare_external_connect",
    "generic_external_connect",
}
RECON_HEURISTIC_TOKENS = ("recon", "scan", "discovery", "enumerat")
PERSISTENCE_HEURISTIC_TOKENS = ("service_to_shell", "persist", "startup", "service")


def _str_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if isinstance(item, str) and item]


def _match_metadata(match: Any) -> dict[str, Any]:
    if isinstance(match, dict):
        metadata = match.get("metadata", {})
    else:
        metadata = getattr(match, "metadata", {})
    return dict(metadata or {}) if isinstance(metadata, dict) else {}


def _match_rule_id(match: Any) -> str:
    if isinstance(match, dict):
        return str(match.get("rule_id") or "")
    return str(getattr(match, "rule_id", "") or "")


def _match_event_ids(match: Any) -> list[str]:
    if isinstance(match, dict):
        return _str_list(match.get("event_ids", []))
    return _str_list(getattr(match, "event_ids", []))


def _match_bindings(match: Any) -> dict[str, Any]:
    if isinstance(match, dict):
        bindings = match.get("bindings", {})
    else:
        bindings = getattr(match, "bindings", {})
    return dict(bindings or {}) if isinstance(bindings, dict) else {}


def _alert_stage_names(alert: Any) -> set[str]:
    if isinstance(alert, dict):
        stages = alert.get("achieved_stages", alert.get("kill_chain_stages", []))
    else:
        stages = getattr(alert, "achieved_stages", getattr(alert, "kill_chain_stages", []))
    return set(_str_list(stages))


def _alert_entities(alert: Any) -> list[str]:
    if isinstance(alert, dict):
        values = alert.get("core_entities", [])
    else:
        values = getattr(alert, "core_entities", [])
    return _str_list(values)


def _coarse_story_bucket(match: Any) -> tuple[str, str]:
    rule_id = _match_rule_id(match).strip()
    metadata = _match_metadata(match)
    family = str(metadata.get("magic_family") or "").strip().lower()
    heuristic = str(metadata.get("heuristic") or "").strip().lower()
    haystack = " ".join([rule_id, family, heuristic]).lower()

    if family or heuristic:
        label = heuristic or family or rule_id.lower() or "synthetic_activity"
        if family:
            return (f"magic:{family}:{label}", f"{family}:{label}")
        return (f"magic:{label}", label)
    if any(token in haystack for token in ("remote_connect", "connect", "socket", "network", "callback")):
        return ("rule:network_callback", "network_callback")
    if any(token in haystack for token in ("recon", "scan", "discovery", "enumerat")):
        return ("rule:recon", "recon")
    if any(token in haystack for token in ("service", "shell", "exec", "foothold", "persist")):
        return ("rule:follow_on_execution", "follow_on_execution")
    if any(token in haystack for token in ("credential", "shadow", "sudo", "passwd", "auth")):
        return ("rule:credential_access", "credential_access")
    return (f"rule:{rule_id.lower() or 'other'}", rule_id.lower() or "other")


def explain_alert_stage_semantics(
    *,
    alert: Any,
    matches: list[Any],
    event_bytes_by_id: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Classify a correlated alert without changing the detector's raw stage scores."""

    event_bytes_by_id = event_bytes_by_id or {}
    stage_names = _alert_stage_names(alert)
    core_entities = _alert_entities(alert)
    has_external_entity = any(entity.startswith(("ip:", "net:", "dns:", "web:")) for entity in core_entities)

    synthetic_count = 0
    by_family: dict[str, int] = defaultdict(int)
    heuristics: dict[str, int] = defaultdict(int)
    high_volume_transfer_count = 0
    low_volume_transfer_count = 0
    unknown_volume_transfer_count = 0
    external_connect_count = 0
    remote_connect_rule_count = 0
    recon_signal_count = 0
    persistence_signal_count = 0
    max_bytes = 0
    remote_connect_subjects: set[str] = set()
    remote_connect_objects: set[str] = set()

    for match in matches:
        rule_id = _match_rule_id(match)
        metadata = _match_metadata(match)
        bindings = _match_bindings(match)
        heuristic = str(metadata.get("heuristic") or "").strip().lower()
        family = str(metadata.get("magic_family") or "").strip().lower()
        haystack = " ".join([rule_id, heuristic, family]).lower()

        if rule_id.startswith("MAGIC_") or metadata.get("synthetic") is True:
            synthetic_count += 1
        if family:
            by_family[family] += 1
        if heuristic:
            heuristics[heuristic] += 1
        if any(token in haystack for token in RECON_HEURISTIC_TOKENS):
            recon_signal_count += 1
        if any(token in haystack for token in PERSISTENCE_HEURISTIC_TOKENS):
            persistence_signal_count += 1

        match_max_bytes = 0
        for event_id in _match_event_ids(match):
            match_max_bytes = max(match_max_bytes, int(event_bytes_by_id.get(event_id, 0)))
        max_bytes = max(max_bytes, match_max_bytes)

        if heuristic in CALLBACK_HEURISTICS or family == "network":
            external_connect_count += 1
        if "remote_connect" in rule_id.lower():
            remote_connect_rule_count += 1
            subject = str(bindings.get("subject") or bindings.get("$subject") or "").strip()
            obj = str(bindings.get("object") or bindings.get("$object") or "").strip()
            if subject:
                remote_connect_subjects.add(subject)
            if obj:
                remote_connect_objects.add(obj)
        if heuristic in EXFIL_HEURISTICS or family == "exfil":
            if heuristic == "burst_external_transfer" or match_max_bytes >= CONFIRMED_EXFIL_BYTES:
                high_volume_transfer_count += 1
            elif match_max_bytes > 0:
                low_volume_transfer_count += 1
            else:
                unknown_volume_transfer_count += 1

    interpreted_stages = sorted(stage_names)
    if "Exfiltration" in stage_names and high_volume_transfer_count == 0:
        interpreted_stages = [stage for stage in interpreted_stages if stage != "Exfiltration"]
        if external_connect_count or low_volume_transfer_count or unknown_volume_transfer_count:
            interpreted_stages.append("Establish Foothold")
        if recon_signal_count:
            interpreted_stages.append("Internal Recon")
        interpreted_stages = sorted(set(interpreted_stages))

    story_class = "correlated_suspicious_activity"
    confidence = "low"
    narrative = (
        "Correlated suspicious activity was detected, but the evidence is not specific enough "
        "for a stronger campaign interpretation."
    )

    if high_volume_transfer_count > 0:
        story_class = "exfil_like_activity"
        confidence = "high"
        narrative = (
            "High-volume outbound transfer evidence was observed. This is exfil-like activity; "
            "treat it as successful exfiltration only when the process and destination context corroborate it."
        )
    elif (
        remote_connect_rule_count == len(matches)
        and remote_connect_rule_count > 0
        and len(remote_connect_subjects) <= 2
        and len(remote_connect_objects) <= 1
    ):
        story_class = "failed_follow_on_attempt"
        confidence = "medium"
        narrative = (
            "A small number of processes repeatedly attempted outbound connections to the same remote destination. "
            "This looks more like an incomplete or failed follow-on action than a broad callback cluster."
        )
    elif low_volume_transfer_count > 0 or unknown_volume_transfer_count > 0:
        story_class = "callback_only"
        confidence = "medium"
        narrative = (
            "Outbound transfer-shaped evidence is low-volume or lacks volume confirmation. "
            "Interpret it as callback, staging, or attempted follow-on activity rather than completed exfiltration."
        )
    elif (
        "Exfiltration" in stage_names
        and synthetic_count == 0
        and (
            (external_connect_count == 0 and not has_external_entity)
            or remote_connect_rule_count == len(matches)
        )
        and high_volume_transfer_count == 0
        and low_volume_transfer_count == 0
        and unknown_volume_transfer_count == 0
    ):
        story_class = "failed_follow_on_attempt"
        confidence = "medium"
        narrative = (
            "The ranked scenario suggests a late-stage or follow-on action, but there is no independent network or "
            "transfer evidence confirming it. Interpret this as a failed or incomplete follow-on attempt."
        )
    elif persistence_signal_count > 0 and (external_connect_count > 0 or has_external_entity):
        story_class = "failed_persistence_or_follow_on"
        confidence = "medium"
        narrative = (
            "Persistence or service-context execution is linked with callback-style network activity. "
            "This reads as failed or incomplete follow-on activity, not a completed mission stage."
        )
    elif external_connect_count > 0 or has_external_entity:
        story_class = "callback_only"
        confidence = "medium"
        narrative = (
            "External connectivity was observed from a suspicious context. "
            "This supports callback or foothold activity, but not successful exfiltration by itself."
        )
    elif recon_signal_count > 0 or "Internal Recon" in stage_names:
        story_class = "recon_centered"
        confidence = "medium"
        narrative = (
            "The component is dominated by reconnaissance or scanning evidence. "
            "Do not promote it to exfiltration without independent transfer-volume support."
        )
    elif "Exfiltration" in stage_names and synthetic_count == 0:
        story_class = "ranked_exfiltration_component_without_magic_support"
        confidence = "low"
        narrative = (
            "The ranked scenario includes an exfiltration stage, but the post-detection evidence "
            "does not independently support a completed exfiltration interpretation."
        )
    elif stage_names:
        story_class = "stage_correlated_activity"
        confidence = "low"
        narrative = (
            "The alert crosses kill-chain stages, but the post-detection evidence is sparse. "
            "Interpret it as a correlated activity cluster rather than a confirmed attack outcome."
        )

    return {
        "story_class": story_class,
        "confidence": confidence,
        "narrative": narrative,
        "evidence": {
            "synthetic_count": synthetic_count,
            "synthetic_by_family": dict(sorted(by_family.items())),
            "heuristics": dict(sorted(heuristics.items())),
            "kill_chain_stages": sorted(stage_names),
            "interpreted_stages": interpreted_stages,
            "high_volume_transfer_count": high_volume_transfer_count,
            "low_volume_transfer_count": low_volume_transfer_count,
            "unknown_volume_transfer_count": unknown_volume_transfer_count,
            "external_connect_count": external_connect_count,
            "remote_connect_rule_count": remote_connect_rule_count,
            "remote_connect_subject_count": len(remote_connect_subjects),
            "remote_connect_object_count": len(remote_connect_objects),
            "recon_signal_count": recon_signal_count,
            "persistence_signal_count": persistence_signal_count,
            "max_observed_transfer_bytes": max_bytes,
            "total_match_count": len(matches),
        },
    }


def build_alert_substories(
    *,
    alert: Any,
    matches: list[Any],
    event_bytes_by_id: dict[str, int] | None = None,
) -> list[dict[str, Any]]:
    buckets: dict[str, dict[str, Any]] = {}
    for match in matches:
        key, label = _coarse_story_bucket(match)
        bucket = buckets.setdefault(key, {"label": label, "matches": []})
        bucket["matches"].append(match)

    substories: list[dict[str, Any]] = []
    for key, bucket in sorted(buckets.items(), key=lambda item: (-len(item[1]["matches"]), item[0])):
        story = explain_alert_stage_semantics(
            alert=alert,
            matches=bucket["matches"],
            event_bytes_by_id=event_bytes_by_id,
        )
        substories.append(
            {
                "substory_id": key,
                "label": bucket["label"],
                "match_count": len(bucket["matches"]),
                **story,
            }
        )
    return substories
