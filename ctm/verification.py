import hashlib
import json
import re
from datetime import datetime
from typing import Any, Protocol

from ctm.models import Finding

VALID_STATUSES = {"validated", "confirmed"}
VALID_DECISIONS = {"verified", "rejected"}
AUDIT_TRAIL_KEY = "verification_audit_trail"
VERIFICATION_PERMISSIONS = {
    "verified": "finding:verify",
    "rejected": "finding:reject",
}


class VerificationAuthorizer(Protocol):
    """Trusted adapter to the application's authenticated identity and ACL."""

    def authorize(self, finding_id: str, permission: str) -> str:
        """Authorize an action and return its authenticated reviewer subject."""
        ...


class VerificationAuditStore(Protocol):
    """Durable storage used as the source of truth for review history."""

    def events_for(self, finding_id: str) -> list[dict[str, Any]]:
        """Load and validate the finding's persisted review history."""
        ...

    def append_event(self, finding_id: str, event: dict[str, Any]) -> None:
        """Atomically append an event that extends the persisted history."""
        ...


def _valid_timestamp(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False

    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"

    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return False

    return parsed.tzinfo is not None and parsed.utcoffset() is not None


def _evidence_details(
    *,
    evidence_type: str,
    verification_method: str,
    observed_at: str,
    artifact_sha256: str | None,
) -> dict[str, Any]:
    if not isinstance(evidence_type, str) or not evidence_type.strip():
        raise ValueError("evidence_type must be a non-empty string")
    if not isinstance(verification_method, str) or not verification_method.strip():
        raise ValueError("verification_method must be a non-empty string")
    if not _valid_timestamp(observed_at):
        raise ValueError("observed_at must be a timezone-aware ISO-8601 timestamp")
    if artifact_sha256 is not None and (
        not isinstance(artifact_sha256, str)
        or re.fullmatch(r"[0-9a-fA-F]{64}", artifact_sha256) is None
    ):
        raise ValueError("artifact_sha256 must be a 64-character hexadecimal digest")
    details: dict[str, Any] = {
        "type": evidence_type.strip(),
        "method": verification_method.strip(),
        "observed_at": observed_at.strip(),
    }
    if artifact_sha256 is not None:
        details["artifact_sha256"] = artifact_sha256.lower()
    return details


def _valid_evidence_details(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    if not isinstance(value.get("type"), str) or not value["type"].strip():
        return False
    if not isinstance(value.get("method"), str) or not value["method"].strip():
        return False
    if not _valid_timestamp(value.get("observed_at")):
        return False
    artifact_sha256 = value.get("artifact_sha256")
    return artifact_sha256 is None or (
        isinstance(artifact_sha256, str)
        and re.fullmatch(r"[0-9a-fA-F]{64}", artifact_sha256) is not None
    )


def has_controlled_verification(provenance: Any) -> bool:
    """Return whether provenance contains a complete CTM verification record."""
    if not isinstance(provenance, dict):
        return False

    reviewer_id = provenance.get("reviewer_id")
    evidence_reference = provenance.get("evidence_reference")

    evidence_details = provenance.get("evidence_details")
    if evidence_details is not None and not _valid_evidence_details(evidence_details):
        return False

    return (
        provenance.get("status_origin") == "ctm_verified"
        and provenance.get("independently_verified") is True
        and provenance.get("decision") == "verified"
        and isinstance(reviewer_id, str)
        and bool(reviewer_id.strip())
        and isinstance(evidence_reference, str)
        and bool(evidence_reference.strip())
        and _valid_timestamp(provenance.get("verified_at"))
    )


def _event_hash(event: dict[str, Any]) -> str:
    """Calculate a stable hash for an audit event, excluding its own hash."""
    payload = {key: value for key, value in event.items() if key != "event_hash"}
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_audit_trail(events: Any) -> bool:
    """Check audit event hashes and links from the beginning of the trail."""
    if not isinstance(events, list):
        return False

    previous_hash = ""

    for event in events:
        if not isinstance(event, dict):
            return False

        if event.get("previous_event_hash") != previous_hash:
            return False
        reviewer_id = event.get("reviewer_id")
        evidence_reference = event.get("evidence_reference")
        if (
            not isinstance(reviewer_id, str)
            or not reviewer_id.strip()
            or not isinstance(evidence_reference, str)
            or not evidence_reference.strip()
            or not _valid_timestamp(event.get("verified_at"))
            or (
                event.get("evidence_details") is not None
                and not _valid_evidence_details(event.get("evidence_details"))
            )
            or event.get("decision") not in VALID_DECISIONS
            or not isinstance(event.get("previous_status"), str)
            or not isinstance(event.get("new_status"), str)
        ):
            return False

        recorded_hash = event.get("event_hash")
        if not isinstance(recorded_hash, str) or not recorded_hash:
            return False

        try:
            expected_hash = _event_hash(event)
        except (TypeError, ValueError):
            return False
        if recorded_hash != expected_hash:
            return False

        previous_hash = recorded_hash

    return True


def restore_verification_history(
    finding: Finding,
    *,
    audit_store: VerificationAuditStore,
) -> None:
    """Restore verification-derived status and provenance from durable history."""
    events = audit_store.events_for(finding.id)
    existing_events = finding.evidence.get(AUDIT_TRAIL_KEY)
    if existing_events is not None and existing_events != events:
        raise ValueError("finding audit trail does not match persistent audit history")

    if not events:
        return

    last_event = events[-1]
    decision = last_event.get("decision")
    if decision not in VALID_DECISIONS:
        raise ValueError("persistent verification audit decision is invalid")

    finding.vulnerability["status"] = last_event["new_status"]
    provenance = {
        "status_origin": "ctm_verified" if decision == "verified" else "ctm_reviewed",
        "independently_verified": decision == "verified",
        "decision": decision,
        "reviewer_id": last_event["reviewer_id"],
        "verified_at": last_event["verified_at"],
        "evidence_reference": last_event["evidence_reference"],
    }
    if last_event.get("evidence_details") is not None:
        provenance["evidence_details"] = last_event["evidence_details"]
    finding.evidence["validation_provenance"] = provenance
    finding.evidence[AUDIT_TRAIL_KEY] = events


def record_verification(
    finding: Finding,
    *,
    authorizer: VerificationAuthorizer,
    audit_store: VerificationAuditStore,
    evidence_reference: str,
    verified_at: str,
    decision: str,
    status: str = "validated",
    evidence_type: str = "reference",
    verification_method: str = "unspecified",
    observed_at: str | None = None,
    artifact_sha256: str | None = None,
) -> None:
    """Record a review result on a CTM finding.

    The authorizer must be supplied by trusted application code. It must resolve
    the authenticated identity and enforce the requested decision permission.
    This operation does not itself authenticate the reviewer.
    Evidence references should point to controlled records, not contain secrets.

    The audit store is the durable source of truth. Its database must be
    protected by deployment-level filesystem access controls.
    """
    if not isinstance(evidence_reference, str) or not evidence_reference.strip():
        raise ValueError("evidence_reference must be a non-empty string")

    if not _valid_timestamp(verified_at):
        raise ValueError("verified_at must be a timezone-aware ISO-8601 timestamp")

    evidence_details = _evidence_details(
        evidence_type=evidence_type,
        verification_method=verification_method,
        observed_at=observed_at or verified_at,
        artifact_sha256=artifact_sha256,
    )

    if not isinstance(decision, str) or decision not in VALID_DECISIONS:
        raise ValueError("decision must be 'verified' or 'rejected'")

    if decision == "verified" and (
        not isinstance(status, str) or status not in VALID_STATUSES
    ):
        raise ValueError("verified status must be 'validated' or 'confirmed'")

    reviewer_id = authorizer.authorize(
        finding.id,
        VERIFICATION_PERMISSIONS[decision],
    )
    if not isinstance(reviewer_id, str) or not reviewer_id.strip():
        raise PermissionError("authorizer did not provide an authenticated reviewer")

    audit_trail = finding.evidence.get(AUDIT_TRAIL_KEY, [])
    if not isinstance(audit_trail, list) or not verify_audit_trail(audit_trail):
        raise ValueError("existing verification audit trail is invalid")

    persisted_trail = audit_store.events_for(finding.id)
    if audit_trail != persisted_trail:
        raise ValueError(
            "finding audit trail does not match persistent audit history; "
            "restore it before recording another review"
        )

    previous_status = finding.vulnerability.get("status", "discovered")
    if persisted_trail and previous_status != persisted_trail[-1]["new_status"]:
        raise ValueError(
            "finding status does not match persistent audit history; "
            "restore it before recording another review"
        )
    new_status = status if decision == "verified" else previous_status
    previous_hash = audit_trail[-1]["event_hash"] if audit_trail else ""

    event = {
        "reviewer_id": reviewer_id.strip(),
        "evidence_reference": evidence_reference.strip(),
        "evidence_details": evidence_details,
        "verified_at": verified_at.strip(),
        "decision": decision,
        "previous_status": previous_status,
        "new_status": new_status,
        "previous_event_hash": previous_hash,
    }
    event["event_hash"] = _event_hash(event)

    audit_store.append_event(finding.id, event)

    if decision == "verified":
        finding.vulnerability["status"] = status
        origin = "ctm_verified"
        independently_verified = True
    else:
        origin = "ctm_reviewed"
        independently_verified = False

    provenance = {
        "status_origin": origin,
        "independently_verified": independently_verified,
        "decision": decision,
        "reviewer_id": reviewer_id.strip(),
        "verified_at": verified_at.strip(),
        "evidence_reference": evidence_reference.strip(),
        "evidence_details": evidence_details,
    }
    finding.evidence["validation_provenance"] = provenance

    audit_trail.append(event)
    finding.evidence[AUDIT_TRAIL_KEY] = audit_trail
