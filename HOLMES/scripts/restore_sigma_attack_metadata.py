from __future__ import annotations

import argparse
import json
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


TECHNIQUE_TAG_RE = re.compile(r"^attack\.t\d{4}(?:\.\d{3})?$")
MITRE_TACTICS = {
    "collection",
    "command-and-control",
    "credential-access",
    "defense-evasion",
    "discovery",
    "execution",
    "exfiltration",
    "impact",
    "initial-access",
    "lateral-movement",
    "persistence",
    "privilege-escalation",
    "reconnaissance",
    "resource-development",
}


@dataclass(frozen=True)
class SigmaAttackMetadata:
    sigma_id: str | None
    title: str
    source_path: str
    attack_tags: tuple[str, ...]
    mitre_tactics: tuple[str, ...]
    mitre_techniques: tuple[str, ...]
    attack_other_tags: tuple[str, ...]


def _normalize_key(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", value.lower())


def _normalize_technique(tag: str) -> str:
    return tag.removeprefix("attack.").upper()


def _normalize_tactic(tag: str) -> str:
    return tag.removeprefix("attack.")


def split_attack_tags(tags: Any) -> tuple[list[str], list[str], list[str], list[str]]:
    if not isinstance(tags, list):
        return [], [], [], []

    attack_tags: list[str] = []
    tactics: list[str] = []
    techniques: list[str] = []
    other: list[str] = []
    seen: set[str] = set()

    for raw in tags:
        if not isinstance(raw, str):
            continue
        tag = raw.strip().lower()
        if not tag.startswith("attack.") or tag in seen:
            continue
        seen.add(tag)
        attack_tags.append(tag)
        if TECHNIQUE_TAG_RE.match(tag):
            techniques.append(_normalize_technique(tag))
        elif _normalize_tactic(tag) in MITRE_TACTICS:
            tactics.append(_normalize_tactic(tag))
        else:
            other.append(tag)

    return attack_tags, tactics, techniques, other


def load_sigma_attack_metadata(sigma_roots: list[Path]) -> list[SigmaAttackMetadata]:
    records: list[SigmaAttackMetadata] = []
    for root in sigma_roots:
        if not root.exists():
            continue
        for path in sorted(root.rglob("*.yml")) + sorted(root.rglob("*.yaml")):
            payload = yaml.safe_load(path.read_text(encoding="utf-8", errors="ignore")) or {}
            if not isinstance(payload, dict):
                continue
            title = payload.get("title")
            if not isinstance(title, str) or not title.strip():
                continue
            attack_tags, tactics, techniques, other = split_attack_tags(payload.get("tags"))
            if not attack_tags:
                continue
            sigma_id = payload.get("id")
            records.append(
                SigmaAttackMetadata(
                    sigma_id=sigma_id if isinstance(sigma_id, str) else None,
                    title=title.strip(),
                    source_path=str(path),
                    attack_tags=tuple(attack_tags),
                    mitre_tactics=tuple(tactics),
                    mitre_techniques=tuple(techniques),
                    attack_other_tags=tuple(other),
                )
            )
    return records


def _unique_index(records: list[SigmaAttackMetadata], key_fn) -> dict[str, SigmaAttackMetadata]:
    grouped: dict[str, list[SigmaAttackMetadata]] = defaultdict(list)
    for record in records:
        key = key_fn(record)
        if key:
            grouped[key].append(record)
    return {key: values[0] for key, values in grouped.items() if len(values) == 1}


def _ambiguous_keys(records: list[SigmaAttackMetadata], key_fn) -> set[str]:
    grouped: dict[str, int] = defaultdict(int)
    for record in records:
        key = key_fn(record)
        if key:
            grouped[key] += 1
    return {key for key, count in grouped.items() if count > 1}


def _metadata_payload(record: SigmaAttackMetadata) -> dict[str, Any]:
    return {
        "sigma_attack_source_path": record.source_path,
        "sigma_rule_id": record.sigma_id,
        "sigma_title": record.title,
        "attack_tags": list(record.attack_tags),
        "mitre_tactics": list(record.mitre_tactics),
        "mitre_techniques": list(record.mitre_techniques),
        "attack_other_tags": list(record.attack_other_tags),
    }


def _source_stem(rule: dict[str, Any]) -> str:
    metadata = rule.get("metadata")
    if not isinstance(metadata, dict):
        return ""
    source = metadata.get("source_rule_path")
    if not isinstance(source, str):
        return ""
    return Path(source).stem


def restore_attack_metadata(bundle: dict[str, Any], sigma_records: list[SigmaAttackMetadata]) -> tuple[dict[str, Any], dict[str, Any]]:
    rules = bundle.get("rules")
    if not isinstance(rules, list):
        raise ValueError("input rule bundle must contain a rules list")

    by_title = _unique_index(sigma_records, lambda r: _normalize_key(r.title))
    by_stem = _unique_index(sigma_records, lambda r: Path(r.source_path).stem)
    ambiguous_titles = _ambiguous_keys(sigma_records, lambda r: _normalize_key(r.title))
    ambiguous_stems = _ambiguous_keys(sigma_records, lambda r: Path(r.source_path).stem)

    restored: list[dict[str, Any]] = []
    matched = 0
    matched_by_title = 0
    matched_by_source_stem = 0
    unmatched: list[dict[str, str | None]] = []
    ambiguous: list[dict[str, str | None]] = []

    for item in rules:
        if not isinstance(item, dict):
            restored.append(item)
            continue
        rule = dict(item)
        name = str(rule.get("name") or "")
        title_key = _normalize_key(name)
        stem = _source_stem(rule)

        record: SigmaAttackMetadata | None = None
        method: str | None = None
        if title_key in ambiguous_titles:
            ambiguous.append({"rule_id": rule.get("rule_id"), "name": name, "reason": "title"})
        elif title_key in by_title:
            record = by_title[title_key]
            method = "title"
        elif stem in ambiguous_stems:
            ambiguous.append({"rule_id": rule.get("rule_id"), "name": name, "reason": "source_stem"})
        elif stem in by_stem:
            record = by_stem[stem]
            method = "source_stem"

        if record is None:
            unmatched.append({"rule_id": rule.get("rule_id"), "name": name, "source_rule_path": stem or None})
            restored.append(rule)
            continue

        metadata = dict(rule.get("metadata") or {})
        metadata.update(_metadata_payload(record))
        metadata["attack_metadata_match_method"] = method
        rule["metadata"] = metadata
        matched += 1
        matched_by_title += int(method == "title")
        matched_by_source_stem += int(method == "source_stem")
        restored.append(rule)

    restored_bundle = dict(bundle)
    restored_bundle["rules"] = restored
    report = {
        "mode": "sigma_attack_metadata_restore",
        "rules_total": len(rules),
        "sigma_attack_records": len(sigma_records),
        "matched": matched,
        "matched_pct": round((matched / len(rules) * 100.0) if rules else 0.0, 4),
        "matched_by_title": matched_by_title,
        "matched_by_source_stem": matched_by_source_stem,
        "unmatched": len(unmatched),
        "ambiguous": len(ambiguous),
        "unmatched_examples": unmatched[:50],
        "ambiguous_examples": ambiguous[:50],
    }
    return restored_bundle, report


def _load_bundle(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, list):
        return {"rules": payload}
    if not isinstance(payload, dict):
        raise ValueError("input must be a JSON object or list")
    return payload


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Restore Sigma ATT&CK tags into HOLMES rule metadata.")
    parser.add_argument("--input", required=True, help="HOLMES JSON rule bundle to read")
    parser.add_argument("--output", required=True, help="Restored HOLMES JSON rule bundle to write")
    parser.add_argument("--report", required=True, help="JSON restore report path")
    parser.add_argument(
        "--sigma-root",
        action="append",
        default=[],
        help="Sigma YAML root. Can be repeated.",
    )
    return parser


def main() -> int:
    parser = _build_parser()
    args = parser.parse_args()

    sigma_roots = [Path(p) for p in args.sigma_root]
    if not sigma_roots:
        sigma_roots = [
            Path("/home/yoonkeun/SIGMAHQ/sigma/rules"),
            Path("/home/yoonkeun/SIGMAHQ/sigma/rules-emerging-threats"),
            Path("/home/yoonkeun/SIGMAHQ/sigma/rules-threat-hunting"),
        ]

    bundle = _load_bundle(Path(args.input))
    sigma_records = load_sigma_attack_metadata(sigma_roots)
    restored, report = restore_attack_metadata(bundle, sigma_records)

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(restored, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(json.dumps({k: report[k] for k in ("rules_total", "matched", "matched_pct", "unmatched", "ambiguous")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
