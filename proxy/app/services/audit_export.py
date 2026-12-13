"""Project one already-authorized audit page. No pagination or access decisions."""

import math


def project_page(rows: object, owner: object) -> list[dict[str, object]]:
    if not isinstance(owner, str) or not owner.strip() or not isinstance(rows, list):
        raise ValueError("invalid owner or page")
    result = []
    for row in rows:
        if not isinstance(row, dict) or row.get("client_id") != owner:
            raise ValueError("invalid event or client mismatch")
        event_id = row.get("event_id")
        outcome = row.get("outcome")
        if not isinstance(event_id, str) or not event_id.strip():
            raise ValueError("invalid event ID")
        if outcome not in ("allow", "deny", "error"):
            raise ValueError("invalid outcome")
        score = row.get("anomaly_score")
        if score is not None and (
            isinstance(score, bool)
            or not isinstance(score, int | float)
            or (isinstance(score, float) and not math.isfinite(score))
        ):
            raise ValueError("invalid anomaly score")
        notices = row.get("notices", [])
        if not isinstance(notices, list):
            raise ValueError("invalid notices")
        result.append(
            {
                "event_id": event_id,
                "outcome": outcome,
                "anomaly_score": score,
                "notice_count": len(notices),
            }
        )
    return result
