"""Read a dropped batch atomically and stack input contents without headers."""
from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

from src.credentials import DetectionError
from src.spreadsheet_inputs import TABLE_SUFFIXES, WORKBOOK_SUFFIXES

JSON_SUFFIXES = {'.json', '.jsonc', '.jsonl', '.ndjson'}
SUPPORTED_INPUT_SUFFIXES = TABLE_SUFFIXES | JSON_SUFFIXES | {
    '.txt', '.text', '.log', '.env', '.ini', '.cfg', '.conf', '.config', '.properties',
    '.yaml', '.yml', '.xml', '.toml', '.md', '.sql', '.html', '.htm', '.css',
    '.js', '.ts', '.py', '.sh', '.bat', '.ps1',
}
TEXT_ENCODINGS = {'Auto': None, 'UTF-8': 'utf-8-sig', 'UTF-16': 'utf-16', 'Windows-1252': 'cp1252'}


def supported_input(path):
    path = Path(path)
    return path.suffix.lower() in SUPPORTED_INPUT_SUFFIXES or path.name.lower() == '.env' or path.name.lower().startswith('.env.')


def read_text_file(path, encoding='Auto'):
    try:
        if Path(path).suffix.lower() in WORKBOOK_SUFFIXES:
            raise DetectionError('Open workbook files separately and choose a worksheet.')
        data = Path(path).read_bytes()
        codec = TEXT_ENCODINGS[encoding]
        if codec is None:
            if data.startswith((b'\xff\xfe\x00\x00', b'\x00\x00\xfe\xff')):
                codec = 'utf-32'
            elif data.startswith((b'\xff\xfe', b'\xfe\xff')):
                codec = 'utf-16'
            else:
                codec = 'utf-8-sig'
        text = data.decode(codec)
        if '\x00' in text:
            raise DetectionError('This file contains binary data or needs a different text encoding.')
        return text
    except DetectionError:
        raise
    except (OSError, UnicodeError, KeyError):
        raise DetectionError('Could not read the file. Choose the correct text encoding or use a supported workbook.') from None


_DRIVE_PATH = re.compile(r'^[A-Za-z]:[\\/]')
_URI_DRIVE_PATH = re.compile(r'^/[A-Za-z]:/')


def _file_uri_path(line):
    """Turn a file:// URI into a Path, including Windows drive forms."""
    parts = urlsplit(line)
    if parts.scheme != 'file':
        return None
    if parts.netloc and parts.netloc != 'localhost':
        # file://C:/path puts the drive in the authority; UNC shares are not files.
        if not re.fullmatch(r'[A-Za-z]:', parts.netloc):
            return None
        return Path(unquote(parts.netloc + parts.path))
    path = unquote(parts.path)
    # file:///C:/path yields /C:/path; drop the leading slash for Windows.
    if _URI_DRIVE_PATH.match(path):
        path = path[1:]
    return Path(path)


def clipboard_paths(text):
    """Decode a copied file list, or the plain paths some file managers copy.

    Every line must be a file path so pasted prose that happens to mention one
    absolute path is still pasted as text. A leading copy/cut marker from
    x-special/gnome-copied-files is ignored. Both POSIX and Windows paths are
    accepted because the same code runs on Linux, macOS, and Windows.
    """
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if lines and lines[0] in ('copy', 'cut'):
        lines = lines[1:]
    paths = []
    for line in lines:
        if line.startswith('#'):
            continue
        if line.lower().startswith('file://'):
            path = _file_uri_path(line)
        elif line.startswith(('/', '~')) or _DRIVE_PATH.match(line):
            path = Path(line).expanduser()
        else:
            return []
        if path is None or not path.exists():
            return []
        paths.append(str(path))
    return paths


def folder_files(directory):
    """Import supported direct children in stable order; do not traverse subfolders."""
    try:
        root = Path(directory)
        if not root.is_dir():
            raise OSError()
        paths = sorted((path for path in root.iterdir() if path.is_file() and
                        supported_input(path)),
                       key=lambda path: (path.name.casefold(), path.name))
    except OSError:
        raise DetectionError('Could not read the selected folder.') from None
    if not paths:
        raise DetectionError('No supported text, JSON, table, or workbook files were found in this folder.')
    return [str(path) for path in paths]


def read_file_batch(paths: list[str], encoding='Auto') -> tuple[str, bool]:
    """All files must be readable before the caller changes the input widget."""
    if not paths:
        raise DetectionError("No files were provided.")
    contents = []
    all_json = True
    try:
        for filename in paths:
            path = Path(filename)
            if not path.is_file():
                raise OSError()
            contents.append(read_text_file(path, encoding))
            all_json = all_json and path.suffix.lower() in JSON_SUFFIXES
    except (OSError, UnicodeError):
        raise DetectionError("Could not read the dropped batch. Use readable UTF-8 text or JSON files.") from None
    return '\n\n'.join(contents), all_json


def read_json_batch(paths, encoding='Auto'):
    """Validate boundaries independently; one broken file cannot consume another."""
    from src.json_inputs import parse_inputs
    documents = []
    repaired = False
    for path in paths:
        content, _ = read_file_batch([path], encoding)
        values, changed = parse_inputs(content)
        documents.extend(values)
        repaired = repaired or changed
    return documents, repaired
