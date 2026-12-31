# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
"""Shared account defaults and per-file transport choices."""
from collections.abc import Mapping
from urllib.parse import parse_qsl


def protocol(fields: Mapping[str, object], account: Mapping[str, object] | None = None) -> str:
    return validate_protocol(fields.get('proto', (account or {}).get('proto', 'tcp')))


def validate_protocol(value: object) -> str:
    if not isinstance(value, str) or value not in ('tcp', 'udp'):
        raise ValueError('Expected tcp or udp')
    return value


def form_data(raw: str) -> dict[str, str]:
    # Preserve the panel's existing omission of blank inputs (e.g. expiry),
    # but never silently default a blank or ambiguous profile choice.
    data = {}
    for key, value in parse_qsl(raw, keep_blank_values=True):
        if key in ('proto', 'format') and (not value or key in data):
            raise ValueError('Invalid profile option')
        if value:
            data[key] = value
    protocol(data)
    return data
