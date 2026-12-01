from pathlib import Path

import pytest

from src.file_processing import FileProcessingError, keyword_remove, process_file, read_text_file, safe_output_path


def test_keyword_default_is_case_insensitive_and_whole_word():
    text, count = keyword_remove("OpenAI openai OpenAIs Johnson John", "OpenAI")
    assert text == "  OpenAIs Johnson John" and count == 2


def test_keyword_supports_case_and_substring_modes():
    assert keyword_remove("John john Johnson", "John", case_sensitive=True)[0] == " john Johnson"
    assert keyword_remove("John Johnson", "John", whole_word=False)[0] == " son"


def test_keyword_empty_is_rejected():
    with pytest.raises(FileProcessingError):
        keyword_remove("text", "")


def test_process_preserves_original_and_output_is_parseable(tmp_path: Path):
    source = tmp_path / "conversation.txt"
    source.write_text("OpenAI says OpenAI", encoding="utf-8")
    result = process_file(source, operation="keyword-removed", keyword="OpenAI")
    assert source.read_text(encoding="utf-8") == "OpenAI says OpenAI"
    assert result.output_path.name == "conversation.keyword-removed.txt"
    assert "OpenAI" not in result.output_path.read_text(encoding="utf-8")


def test_output_collision_and_no_stacked_markers(tmp_path: Path):
    source = tmp_path / "conversation.anonymized.txt"
    source.write_text("x")
    (tmp_path / "conversation.anonymized-2.txt").write_text("x")
    assert safe_output_path(source, "anonymized").name == "conversation.anonymized-3.txt"


def test_encoding_and_binary_validation(tmp_path: Path):
    utf16 = tmp_path / "chat.txt"
    utf16.write_text("hello", encoding="utf-16")
    assert read_text_file(utf16)[0] == "hello"
    binary = tmp_path / "chat.log"
    binary.write_bytes(b"a\x00b")
    with pytest.raises(FileProcessingError):
        read_text_file(binary)


def test_unsupported_type_is_rejected(tmp_path: Path):
    source = tmp_path / "chat.pdf"
    source.write_text("hello")
    with pytest.raises(FileProcessingError):
        process_file(source, operation="keyword-removed", keyword="hello")
