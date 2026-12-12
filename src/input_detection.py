"""Choose a redaction mode from pasted input, using only local heuristics."""
from __future__ import annotations

import re

from src.credentials import DetectionError
from src.csv_redactor import _rows
from src.json_inputs import parse_inputs

AUTO_MODE = 'Auto (detect from input)'
JSON_MODE = 'JSON values under keys'
TABLE_MODE = 'CSV / TSV columns'
CONFIG_MODE = 'Credentials in text / config'
CHAT_MODE = 'Chat PII'

_CONFIG_LINE = re.compile(r'^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*[=:]\s*\S')
_SECRET_NAME = re.compile(
    r'(?i)(password|passwd|token|secret|key|auth|credential|cookie|proxy|dsn|session|signature|salt|hash|pwd)')


def _looks_like_json(text):
    try:
        documents, _repaired = parse_inputs(text)
    except DetectionError:
        return False
    return bool(documents) and isinstance(documents[0], (dict, list))


def _table_width(text):
    """Return the column count of a confident table, or 0.

    Tabs are unambiguous. Other separators need three or more columns so that
    prose with a comma per line is not mistaken for a table.
    """
    for delimiter in ('\t', ',', ';', '|'):
        try:
            rows = _rows(text, delimiter)
        except DetectionError:
            continue
        if len(rows) < 2:
            continue
        width = len(rows[0])
        if width < 2 or any(len(row) != width for row in rows):
            continue
        if delimiter == '\t' or width >= 3:
            return width
    return 0


def _config_lines(text):
    lines = [line for line in text.splitlines()
             if line.strip() and not line.lstrip().startswith(('#', '//'))]
    matched = 0
    for line in lines:
        match = _CONFIG_LINE.match(line)
        if not match:
            continue
        name = match.group(1)
        if '_' in name or name.isupper() or _SECRET_NAME.search(name):
            matched += 1
    if len(lines) == 1:
        return matched == 1
    return matched >= 2 and matched >= 0.6 * len(lines)


def detect_mode(text):
    """Return the best redaction mode for pasted text, or None when empty."""
    if not text.strip():
        return None
    if _looks_like_json(text):
        return JSON_MODE
    if _table_width(text):
        return TABLE_MODE
    if _config_lines(text):
        return CONFIG_MODE
    return CHAT_MODE
