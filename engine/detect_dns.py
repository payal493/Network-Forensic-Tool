"""Detect DNS query names with multiple potential tunneling indicators."""

from __future__ import annotations

import math
import re
from collections import Counter
from numbers import Real
from typing import Any

import pandas as pd


DEFAULT_MAX_QUERY_LENGTH = 100
DEFAULT_MIN_SUSPICIOUS_LABEL_LENGTH = 20
DEFAULT_ENTROPY_THRESHOLD = 3.5
_DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}\.?$)(?:[A-Za-z0-9](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.?$"
)


def _parse_timestamp(value: object) -> pd.Timestamp | None:
    """Return a UTC timestamp, or ``None`` for missing or invalid values."""
    if value is None or pd.isna(value):
        return None
    parsed = pd.to_datetime(value, errors="coerce", utc=True)
    return None if pd.isna(parsed) else parsed


def _normalize_query(value: object) -> str | None:
    """Normalize a DNS name while rejecting malformed or empty names."""
    if not isinstance(value, str):
        return None
    query = value.strip().lower().rstrip(".")
    if not query or not _DOMAIN_PATTERN.fullmatch(query):
        return None
    return query


def shannon_entropy(label: str) -> float:
    """Calculate Shannon entropy in bits per character for one DNS label.

    For character probabilities ``p``, entropy is ``-sum(p * log2(p))``.
    Higher values indicate a more varied character distribution, but entropy
    alone is not evidence of DNS tunneling.
    """
    if not label:
        return 0.0
    counts = Counter(label)
    length = len(label)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def _validate_configuration(
    max_query_length: object,
    min_suspicious_label_length: object,
    entropy_threshold: object,
) -> None:
    if (
        isinstance(max_query_length, bool)
        or not isinstance(max_query_length, int)
        or max_query_length < 1
    ):
        raise ValueError("max_query_length must be a positive integer")
    if (
        isinstance(min_suspicious_label_length, bool)
        or not isinstance(min_suspicious_label_length, int)
        or min_suspicious_label_length < 1
    ):
        raise ValueError("min_suspicious_label_length must be a positive integer")
    if (
        isinstance(entropy_threshold, bool)
        or not isinstance(entropy_threshold, Real)
        or entropy_threshold < 0
    ):
        raise ValueError("entropy_threshold must be a non-negative number")


def _confidence(indicator_count: int) -> float:
    """Return an explainable indicator-count heuristic, not a probability."""
    return round(min(1.0, 0.5 + 0.2 * max(0, indicator_count - 2)), 2)


def detect_dns_tunneling(
    dns_df: pd.DataFrame,
    max_query_length: int = DEFAULT_MAX_QUERY_LENGTH,
    min_suspicious_label_length: int = DEFAULT_MIN_SUSPICIOUS_LABEL_LENGTH,
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
) -> list[dict[str, Any]]:
    """Find DNS names with multiple potential tunneling indicators.

    A query alerts only when at least two indicators are present:

    * the complete name exceeds ``max_query_length``;
    * a label is at least ``min_suspicious_label_length`` characters; or
    * a label's Shannon entropy reaches ``entropy_threshold``.

    Names with at least two subdomain labels also receive a structural
    indicator when they already have a length or entropy anomaly. This is a
    heuristic for triage, not proof of tunneling or data exfiltration.
    """
    _validate_configuration(
        max_query_length,
        min_suspicious_label_length,
        entropy_threshold,
    )
    if dns_df.empty:
        return []
    required = {"id.orig_h", "query"}
    if not required.issubset(dns_df.columns):
        return []
    timestamp_column = (
        "ts" if "ts" in dns_df.columns
        else "ts_dns" if "ts_dns" in dns_df.columns
        else None
    )
    if timestamp_column is None:
        return []

    alerts: list[dict[str, Any]] = []
    for _, row in dns_df.iterrows():
        query = _normalize_query(row.get("query"))
        timestamp = _parse_timestamp(row.get(timestamp_column))
        source = row.get("id.orig_h")
        if query is None or timestamp is None or not isinstance(source, str):
            continue

        labels = query.split(".")
        label_entropies = [shannon_entropy(label) for label in labels]
        long_query = len(query) > max_query_length
        long_label = any(
            len(label) >= min_suspicious_label_length for label in labels
        )
        high_entropy = any(
            len(label) >= min_suspicious_label_length
            and entropy >= entropy_threshold
            for label, entropy in zip(labels, label_entropies)
        )
        subdomain_labels = labels[:-2] if len(labels) > 2 else []
        structured_subdomain = len(subdomain_labels) >= 2

        indicators = []
        if long_query:
            indicators.append("long_query")
        if long_label:
            indicators.append("long_subdomain_label")
        if high_entropy:
            indicators.append("high_entropy_label")
        if structured_subdomain and (long_query or long_label or high_entropy):
            indicators.append("deep_subdomain_structure")
        if len(indicators) < 2:
            continue

        alerts.append(
            {
                "source_host": source,
                "queried_domain": query,
                "timestamp": row.get(timestamp_column),
                "evidence_uid": (
                    None
                    if pd.isna(row.get("uid"))
                    else row.get("uid")
                ),
                "anomaly_indicators": indicators,
                "reason": (
                    "DNS query has multiple potential tunneling indicators: "
                    + ", ".join(indicators)
                ),
                "confidence": _confidence(len(indicators)),
            }
        )

    return alerts


detect_dns = detect_dns_tunneling


__all__ = [
    "detect_dns",
    "detect_dns_tunneling",
    "shannon_entropy",
]
