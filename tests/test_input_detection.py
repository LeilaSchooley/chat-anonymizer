from src.input_detection import (
    CHAT_MODE,
    CONFIG_MODE,
    JSON_MODE,
    TABLE_MODE,
    detect_mode,
)


def test_json_documents_detect_json_mode():
    assert detect_mode('{"token":"synthetic"}') == JSON_MODE
    assert detect_mode('{"a":1}\n{"b":2}') == JSON_MODE
    assert detect_mode('[{"a":1}, {"b":2}]') == JSON_MODE


def test_tab_table_detects_table_mode():
    assert detect_mode('record\ta@example.test\n1\tb@example.test') == TABLE_MODE


def test_wide_comma_table_detects_table_mode():
    assert detect_mode('record,order,email,amount\nid,1001,a@example.test,14999') == TABLE_MODE


def test_two_column_comma_table_is_left_to_the_user():
    assert detect_mode('id,email\n1,a@example.test') == CHAT_MODE


def test_config_assignments_detect_config_mode():
    assert detect_mode('PROXY_PASSWORD=synthetic\nPROXY_URL=socks5://127.0.0.1:1080') == CONFIG_MODE
    assert detect_mode('export API_KEY=synthetic\nexport API_HOST=example.test') == CONFIG_MODE


def test_chat_transcript_stays_chat_mode():
    assert detect_mode('[12:30] Alice: hi, there\n[12:31] Bob: hello') == CHAT_MODE
    assert detect_mode('Alice: can you send the report?\nBob: sure') == CHAT_MODE


def test_empty_input_has_no_mode():
    assert detect_mode('') is None
    assert detect_mode('  \n\t ') is None
