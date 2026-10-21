"""Detect unusually large outbound transfers to external destinations."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from numbers import Real
from typing import Any

import pandas as pd

from pipeline.baseline import is_internal


DEFAULT_BYTE_MULTIPLIER = 10.0
DEFAULT_MIN_OUTBOUND_BYTES = 1_000_000


def _parse_timestamp(value: object) -> pd.Timestamp | None:
    """Return a UTC timestamp, or ``None`` when the value is invalid."""
    if value is None or pd.isna(value):
        return None
    parsed = pd.to_datetime(value, errors="coerce", utc=True)
    return None if pd.isna(parsed) else parsed


def _parse_bytes(value: object) -> float | None:
    """Return a non-negative numeric byte count, or ``None`` if unusable."""
    try:
        parsed = pd.to_numeric(value, errors="coerce")
    except (TypeError, ValueError):
        return None
    if pd.isna(parsed) or parsed < 0:
        return None
    return float(parsed)


def _parse_uid(value: object) -> object:
    return None if pd.isna(value) else value


def _confidence(
    outbound_bytes: float,
    baseline_bytes: float,
    threshold_bytes: float,
) -> float:
    """Return an explainable anomaly score, not a calibrated probability."""
    ratio = outbound_bytes / baseline_bytes if baseline_bytes > 0 else 2.0
    ratio_component = min(0.6, max(0.0, (ratio - 1.0) / 10.0))
    threshold_component = 0.3 if outbound_bytes >= threshold_bytes else 0.0
    return round(min(1.0, 0.4 + ratio_component + threshold_component), 2)


def detect_exfiltration(
    conn_df: pd.DataFrame,
    baseline: Mapping[str, Mapping[str, Any]],
    byte_multiplier: float = DEFAULT_BYTE_MULTIPLIER,
    min_outbound_bytes: int | float = DEFAULT_MIN_OUTBOUND_BYTES,
    allowlisted_destinations: Iterable[str] | None = None,
) -> list[dict[str, Any]]:
    """Flag unusually large source-originated transfers to external IPs.

    A record is flagged only when its ``orig_bytes`` is at least both:

    * ``min_outbound_bytes``; and
    * the source baseline's ``avg_bytes_per_session`` multiplied by
      ``byte_multiplier``.

    ``orig_bytes`` represents bytes sent by ``id.orig_h``. ``resp_bytes`` is
    intentionally not added because responder bytes are not outbound bytes
    from the source host. The confidence value is a transparent heuristic
    based on the size ratio and threshold crossing; it is not a probability
    and does not prove malicious exfiltration.
    """
    _validate_configuration(byte_multiplier, min_outbound_bytes)
    if conn_df.empty or not baseline:
        return []

    required = {"id.orig_h", "id.resp_h", "orig_bytes"}
    if not required.issubset(conn_df.columns) or "ts" not in conn_df.columns:
        return []

    allowlist = {str(destination) for destination in (allowlisted_destinations or [])}
    alerts: list[dict[str, Any]] = []

    for _, row in conn_df.iterrows():
        source = row.get("id.orig_h")
        destination = row.get("id.resp_h")
        if not isinstance(source, str) or not isinstance(destination, str):
            continue
        if is_internal(destination) or destination in allowlist:
            continue
        if source not in baseline:
            continue

        timestamp = _parse_timestamp(row.get("ts"))
        outbound_bytes = _parse_bytes(row.get("orig_bytes"))
        if timestamp is None or outbound_bytes is None:
            continue

        try:
            baseline_bytes = _parse_bytes(
                baseline[source].get("avg_bytes_per_session")
            )
        except AttributeError:
            continue
        if baseline_bytes is None:
            continue

        threshold_bytes = max(
            float(min_outbound_bytes),
            baseline_bytes * float(byte_multiplier),
        )
        if outbound_bytes < threshold_bytes:
            continue

        alerts.append(
            {
                "source_host": source,
                "destination_ip": destination,
                "timestamp": row.get("ts"),
                "outbound_bytes": int(outbound_bytes)
                if outbound_bytes.is_integer()
                else outbound_bytes,
                "evidence_uid": _parse_uid(row.get("uid")),
                "reason": (
                    f"orig_bytes ({outbound_bytes:g}) meets or exceeds "
                    f"{byte_multiplier:g}x baseline average "
                    f"({baseline_bytes:g}) and minimum transfer threshold "
                    f"({min_outbound_bytes:g})"
                ),
                "confidence": _confidence(
                    outbound_bytes,
                    baseline_bytes,
                    threshold_bytes,
                ),
            }
        )

    return alerts


def _validate_configuration(
    byte_multiplier: object,
    min_outbound_bytes: object,
) -> None:
    if (
        isinstance(byte_multiplier, bool)
        or not isinstance(byte_multiplier, Real)
        or byte_multiplier < 1
    ):
        raise ValueError("byte_multiplier must be a number greater than or equal to 1")
    if (
        isinstance(min_outbound_bytes, bool)
        or not isinstance(min_outbound_bytes, Real)
        or min_outbound_bytes < 0
    ):
        raise ValueError("min_outbound_bytes must be a non-negative number")


detect_exfil = detect_exfiltration


__all__ = ["detect_exfil", "detect_exfiltration"]
