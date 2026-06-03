from __future__ import annotations

from pathlib import PurePosixPath
import ipaddress
import re

from engine.io.events import Event

from .types import AnomalyResult

_BROWSERS = ("firefox", "chrome", "chromium", "safari", "edge")
_SHELLS = ("bash", "sh", "zsh", "dash", "ksh", "cmd", "powershell", "pwsh")
_SERVICE_IMAGES = ("sshd", "systemd", "nginx", "apache", "httpd", "cron")
_TRANSFER_TOKENS = ("curl", "wget", "scp", "ftp", "rsync", "nc")
_SENSITIVE_FILES = ("/etc/shadow", "/etc/passwd", "/etc/sudoers", "/root/.ssh", "id_rsa", "authorized_keys")
_EXFIL_BYTES_THRESHOLD = 100_000
_EXFIL_CHUNK_THRESHOLD = 1_024
_PRIVATE_IP_PATTERNS = (
    re.compile(r"^10\."),
    re.compile(r"^192\.168\."),
    re.compile(r"^172\.(1[6-9]|2\d|3[0-1])\."),
    re.compile(r"^127\."),
)


def _lower_text(value: object) -> str:
    return str(value or "").strip().lower()


def _image_family(raw: dict[str, object], fallback_entity: str | None) -> str:
    for key in ("Image", "image", "ParentImage", "TargetImage", "ProcessName"):
        text = _lower_text(raw.get(key))
        if text:
            name = PurePosixPath(text).name.lower()
            if name:
                return name.replace(".exe", "")
    if fallback_entity and ":" in fallback_entity:
        return fallback_entity.split(":", 1)[1].lower()
    return "unknown"


def _contains_any(text: str, needles: tuple[str, ...]) -> bool:
    return any(needle in text for needle in needles)


def _external_ip(value: str | None) -> bool:
    text = _lower_text(value)
    if not text or ":" not in text and "." not in text:
        return False
    if any(pattern.match(text) for pattern in _PRIVATE_IP_PATTERNS):
        return False
    candidate = text
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    try:
        parsed = ipaddress.ip_address(candidate)
    except ValueError:
        return True
    if (
        parsed.is_private
        or parsed.is_loopback
        or parsed.is_link_local
        or parsed.is_multicast
        or parsed.is_reserved
        or parsed.is_unspecified
    ):
        return False
    return True


def _destination_ip(event: Event) -> str:
    raw = event.raw
    for key in ("DestinationIp", "destination_ip", "dest_ip", "RemoteAddress", "remote_ip"):
        value = _lower_text(raw.get(key))
        if value:
            return value
    if event.object and event.object.startswith("ip:"):
        return event.object.split(":", 1)[1].lower()
    return ""


def _stage_slug(stage: str) -> str:
    return stage.lower().replace(" ", "_")


def _is_exfil_send_event(event: Event) -> bool:
    event_type = str(event.event_type_lower or event.event_type or "").strip().lower()
    return event_type in {"event_sendmsg", "event_sendto", "send", "sendto"}


def _exfil_stage(bytes_transferred: int, heuristic: str) -> str:
    """Map exfil-family candidates to a less aggressive paper stage unless transfer volume is high.

    TRACE GT includes post-compromise callbacks and follow-on transfer tooling that look exfil-like
    but are better interpreted as reconnaissance / staging attempts than confirmed exfiltration.
    """
    if heuristic == "burst_external_transfer" or bytes_transferred >= _EXFIL_BYTES_THRESHOLD:
        return "Exfiltration"
    return "Internal Recon"


class HeuristicAnomalyProvider:
    def generate(
        self,
        *,
        event: Event,
        node_info: dict[str, str],
    ) -> list[AnomalyResult]:
        raw = dict(event.raw or {})
        image = _image_family(raw, event.subject)
        object_text = _lower_text(event.object)
        command = " ".join(
            part for part in [
                _lower_text(raw.get("CommandLine")),
                _lower_text(raw.get("TargetCommandLine")),
                _lower_text(raw.get("cmdline")),
            ]
            if part
        )
        destination_ip = _destination_ip(event)
        bytes_transferred = int(event.bytes_transferred or 0)
        emitted: list[AnomalyResult] = []

        if _contains_any(image, _BROWSERS) and _contains_any(command + " " + object_text, _SHELLS):
            emitted.append(
                self._result(
                    event=event,
                    anomaly_id=f"magic-browser-shell-{event.event_id}",
                    synthetic_rule_id="MAGIC_ANOMALOUS_PROCESS_EXEC",
                    stage="Initial Compromise",
                    severity=6.8,
                    anomaly_score=1.45,
                    heuristic="browser_to_shell",
                )
            )

        if _contains_any(object_text + " " + command, _SENSITIVE_FILES):
            heuristic = "credential_file_access" if "shadow" in object_text or "sudoers" in object_text else "generic_sensitive_file_access"
            emitted.append(
                self._result(
                    event=event,
                    anomaly_id=f"magic-sensitive-file-{event.event_id}",
                    synthetic_rule_id="MAGIC_ANOMALOUS_CREDENTIAL_ACCESS" if heuristic == "credential_file_access" else "MAGIC_ANOMALOUS_PROCESS_EXEC",
                    stage="Initial Compromise" if heuristic == "credential_file_access" else "Internal Recon",
                    severity=6.9 if heuristic == "credential_file_access" else 6.2,
                    anomaly_score=1.55 if heuristic == "credential_file_access" else 1.25,
                    heuristic=heuristic,
                )
            )

        if _contains_any(image, _SERVICE_IMAGES) and _contains_any(command + " " + object_text, _SHELLS):
            emitted.append(
                self._result(
                    event=event,
                    anomaly_id=f"magic-service-shell-{event.event_id}",
                    synthetic_rule_id="MAGIC_ANOMALOUS_PROCESS_TREE",
                    stage="Establish Foothold",
                    severity=6.4,
                    anomaly_score=1.35,
                    heuristic="service_to_shell",
                )
            )

        if destination_ip and _external_ip(destination_ip):
            if _is_exfil_send_event(event) and bytes_transferred >= _EXFIL_CHUNK_THRESHOLD:
                emitted.append(
                    self._result(
                        event=event,
                        anomaly_id=f"magic-external-transfer-{event.event_id}",
                        synthetic_rule_id="MAGIC_ANOMALOUS_EXFIL_PATH",
                        stage=_exfil_stage(bytes_transferred, "external_transfer"),
                        severity=7.0,
                        anomaly_score=1.65,
                        heuristic="external_transfer",
                    )
                )
            elif bytes_transferred >= _EXFIL_BYTES_THRESHOLD:
                emitted.append(
                    self._result(
                        event=event,
                        anomaly_id=f"magic-burst-exfil-{event.event_id}",
                        synthetic_rule_id="MAGIC_ANOMALOUS_EXFIL_PATH",
                        stage=_exfil_stage(bytes_transferred, "burst_external_transfer"),
                        severity=7.2,
                        anomaly_score=1.8,
                        heuristic="burst_external_transfer",
                    )
                )
            elif _contains_any(image + " " + command, _TRANSFER_TOKENS):
                emitted.append(
                    self._result(
                        event=event,
                        anomaly_id=f"magic-transfer-connect-{event.event_id}",
                        synthetic_rule_id="MAGIC_ANOMALOUS_NETWORK_PATH",
                        stage="Establish Foothold",
                        severity=6.3,
                        anomaly_score=1.3,
                        heuristic="transfer_external_connect",
                    )
                )
            elif _contains_any(image, _SHELLS):
                emitted.append(
                    self._result(
                        event=event,
                        anomaly_id=f"magic-shell-connect-{event.event_id}",
                        synthetic_rule_id="MAGIC_ANOMALOUS_NETWORK_PATH",
                        stage="Establish Foothold",
                        severity=6.1,
                        anomaly_score=1.25,
                        heuristic="shell_external_connect",
                    )
                )
            else:
                emitted.append(
                    self._result(
                        event=event,
                        anomaly_id=f"magic-rare-connect-{event.event_id}",
                        synthetic_rule_id="MAGIC_ANOMALOUS_NETWORK_PATH",
                        stage="Establish Foothold",
                        severity=6.0,
                        anomaly_score=1.2,
                        heuristic="rare_external_connect",
                    )
                )
        elif bytes_transferred >= _EXFIL_BYTES_THRESHOLD and _contains_any(image + " " + command, _TRANSFER_TOKENS):
            emitted.append(
                self._result(
                    event=event,
                    anomaly_id=f"magic-exfil-{event.event_id}",
                    synthetic_rule_id="MAGIC_ANOMALOUS_EXFIL_PATH",
                    stage=_exfil_stage(bytes_transferred, "external_transfer"),
                    severity=6.8,
                    anomaly_score=1.55,
                    heuristic="external_transfer",
                )
            )

        return emitted

    @staticmethod
    def _result(
        *,
        event: Event,
        anomaly_id: str,
        synthetic_rule_id: str,
        stage: str,
        severity: float,
        anomaly_score: float,
        heuristic: str,
    ) -> AnomalyResult:
        entities: list[str] = []
        if event.subject:
            entities.append(event.subject)
        if event.object and event.object not in entities:
            entities.append(event.object)
        bindings: dict[str, str] = {}
        if event.subject:
            bindings["$subject"] = event.subject
        if event.object:
            bindings["$object"] = event.object
        return AnomalyResult(
            source="magic",
            anomaly_id=anomaly_id,
            synthetic_rule_id=synthetic_rule_id,
            stage=stage,
            severity=severity,
            anomaly_score=anomaly_score,
            subject_entity=event.subject,
            object_entity=event.object,
            entities=entities,
            bindings=bindings,
            metadata={
                "source": "magic",
                "synthetic": True,
                "heuristic": heuristic,
                "heuristic_stage_seed": stage,
                "heuristic_stage_slug": _stage_slug(stage),
            },
            event_ids=[event.event_id],
        )
