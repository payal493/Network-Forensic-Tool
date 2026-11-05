"""Timestamp parsing conventions shared by live analysis components."""

from __future__ import annotations

from numbers import Real
from typing import Any

import pandas as pd


def parse_zeek_timestamp(value: Any) -> pd.Timestamp | None:
    """Parse Zeek timestamps while preserving non-numeric timestamp values.

    Zeek JSON emits numeric ``ts`` values as Unix seconds. Existing batch
    ingestion exposes those values as UTC timestamps, so live analysis uses
    the same convention without changing the raw ingested record.
    """
    if value is None:
        return None
    try:
        missing = pd.isna(value)
    except (TypeError, ValueError):
        missing = False
    if isinstance(missing, bool) and missing:
        return None

    if isinstance(value, Real) and not isinstance(value, bool):
        parsed = pd.to_datetime(
            value,
            unit="s",
            errors="coerce",
            utc=True,
        )
    else:
        parsed = pd.to_datetime(value, errors="coerce", utc=True)
    return None if pd.isna(parsed) else parsed


__all__ = ["parse_zeek_timestamp"]
