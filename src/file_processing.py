"""Safe local file processing shared by the CLI and desktop interface."""

from __future__ import annotations

import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path

from src.anonymizer import ChatAnonymizer

SUPPORTED_SUFFIXES = {".txt", ".chat", ".log", ".csv"}


class FileProcessingError(ValueError):
    """A user-facing error that does not reveal file contents."""


@dataclass(frozen=True)
class ProcessResult:
    output_path: Path
    replacements: int


def read_text_file(path: str | Path) -> tuple[str, str]:
    """Read supported text safely, accepting common Unicode encodings only."""
    source = Path(path)
    if not source.is_file():
        raise FileProcessingError("File could not be read.")
    if source.suffix.lower() not in SUPPORTED_SUFFIXES:
        raise FileProcessingError(
            f"Unsupported file type '{source.suffix or '(no extension)'}'. "
            "Choose a .txt, .chat, .log, or .csv export."
        )
    raw = source.read_bytes()
    # UTF-16 deliberately contains zero bytes; recognize its BOM before the
    # binary-file guard.
    if b"\x00" in raw and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise FileProcessingError("This appears to be a binary file, not a text chat export.")
    for encoding in ("utf-8-sig", "utf-16", "utf-8", "cp1252"):
        try:
            return raw.decode(encoding), encoding
        except UnicodeDecodeError:
            continue
    raise FileProcessingError("The file encoding could not be read. Save it as UTF-8 and try again.")


def keyword_remove(
    text: str,
    keyword: str,
    *,
    case_sensitive: bool = False,
    whole_word: bool = True,
) -> tuple[str, int]:
    """Remove a literal keyword while retaining every other character and line."""
    if not keyword:
        raise FileProcessingError("Enter a keyword to remove.")
    escaped = re.escape(keyword)
    pattern = rf"(?<!\w){escaped}(?!\w)" if whole_word else escaped
    result, count = re.subn(pattern, "", text, flags=0 if case_sensitive else re.IGNORECASE)
    return result, count


def safe_output_path(source: str | Path, operation: str) -> Path:
    source = Path(source)
    suffix = source.suffix
    stem = source.stem
    marker = f".{operation}"
    # Reprocessing a result replaces its operation suffix rather than stacking it.
    for known in (".anonymized", ".keyword-removed"):
        if stem.endswith(known):
            stem = stem[: -len(known)]
            break
    candidate = source.with_name(f"{stem}{marker}{suffix}")
    index = 2
    while candidate.exists():
        candidate = source.with_name(f"{stem}{marker}-{index}{suffix}")
        index += 1
    return candidate


def atomic_write_text(path: str | Path, text: str) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{target.stem}.", suffix=".tmp", dir=target.parent)
    temp_path = Path(temporary)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        # Validate the completed temporary output before replacing nothing.
        temp_path.read_text(encoding="utf-8")
        os.replace(temp_path, target)
    except OSError as exc:
        raise FileProcessingError("Output could not be written.") from exc
    finally:
        temp_path.unlink(missing_ok=True)
    return target


def process_file(
    source: str | Path,
    *,
    operation: str,
    keyword: str = "",
    case_sensitive: bool = False,
    whole_word: bool = True,
    anonymizer_options: dict | None = None,
) -> ProcessResult:
    text, _encoding = read_text_file(source)
    if operation == "anonymize":
        result = ChatAnonymizer(**(anonymizer_options or {})).anonymize(text)
        output_text, replacements = result.text, len(result.entities_found)
    elif operation == "keyword-removed":
        output_text, replacements = keyword_remove(
            text, keyword, case_sensitive=case_sensitive, whole_word=whole_word
        )
    else:
        raise FileProcessingError("Unknown processing operation.")
    output = safe_output_path(source, operation)
    atomic_write_text(output, output_text)
    return ProcessResult(output, replacements)
