from src.gui import main

if __name__ == "__main__":
    import sys
    if "--self-test" in sys.argv:
        stage = "imports"
        try:
            import tkinter as tk
            from src.gui import App, create_root
            from src.json_redactor import redact_json
            from src.anonymizer import ChatAnonymizer
            from src.credentials import CredentialEngine, CredentialPolicy, CustomPattern
            import time
            import json
            stage = "GUI JSON redaction"
            root = create_root()
            root.withdraw()
            app = App(root)
            assert root.TkdndVersion and app.input.dnd_bind('<<Drop>>')
            app.input.insert('1.0', '{"twocaptcha_apikey":"short","count":2}')
            app.redact()
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and not app.status.get().startswith("Done:"):
                root.update()
                time.sleep(0.02)
            assert json.loads(app.output.get('1.0', 'end-1c')) == {"twocaptcha_apikey":"[REDACTED]","count":2}
            stage = "auto mode detection"
            app.mode.set('Auto (detect from input)')
            app.input.delete('1.0', 'end')
            app.input.insert('1.0', 'record\ta@example.test\n1\tb@example.test')
            assert app.current_mode() == 'CSV / TSV columns'
            app.input.delete('1.0', 'end')
            app.input.insert('1.0', 'PROXY_PASSWORD=synthetic\nPROXY_URL=socks5://127.0.0.1:1080')
            assert app.current_mode() == 'Credentials in text / config'
            stage = "GUI five-file drop"
            from tempfile import TemporaryDirectory
            from pathlib import Path
            from types import SimpleNamespace
            with TemporaryDirectory(prefix='anonymizer-test-') as directory:
                paths = []
                for index in range(5):
                    path = Path(directory) / f'input with spaces {index}.json'
                    path.write_text(json.dumps({"token":"synthetic", "index":index}))
                    paths.append(str(path))
                app.input.delete('1.0', 'end')
                payload = root.tk.call('format', '%s', tuple(paths))
                assert app.drop_files(SimpleNamespace(data=payload)) == 'copy'
                app.redact()
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline and not app.status.get().startswith("Done:"):
                    root.update()
                    time.sleep(.02)
                assert json.loads(app.output.get('1.0','end-1c')) == [{'token':'[REDACTED]', 'index':index} for index in range(5)]
                assert 'synthetic' not in app.output.get('1.0','end-1c')
                stage = "GUI folder and multi-file picker"
                from unittest.mock import patch
                app.input.delete('1.0', 'end')
                with patch('src.gui.filedialog.askdirectory', return_value=directory):
                    app.open_folder()
                assert len(json.loads(app.input.get('1.0','end-1c'))) == 5
                app.input.delete('1.0', 'end')
                with patch('src.gui.filedialog.askopenfilenames', return_value=tuple(paths)):
                    app.open_file()
                assert len(json.loads(app.input.get('1.0','end-1c'))) == 5
            stage = "GUI redaction category settings"
            assert all(variable.get() for variable in app.categories.values())
            app.categories['USERNAME'].set(False)
            app.input.delete('1.0', 'end')
            app.input.insert('1.0', '{"username":"alice","password":"synthetic","enabled":false}')
            app.redact()
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and not app.status.get().startswith("Done:"):
                root.update()
                time.sleep(.02)
            assert json.loads(app.output.get('1.0','end-1c')) == {'username':'alice','password':'[REDACTED]','enabled':False}
            app.restore_categories()
            stage = "GUI selective CSV and TSV redaction"
            app.mode.set('CSV / TSV columns')
            app.input.delete('1.0', 'end')
            table = 'record\torder\temail\tamount\nrecord-demo\t1001\tsynthetic@example.test\t14999\n'
            app.input.insert('1.0', table)
            app.csv_header.set(True)
            app.csv_uuid.set(True)
            app.redact()
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and not app.status.get().startswith('Done:'):
                root.update()
                time.sleep(.02)
            assert app.output.get('1.0', 'end-1c') == table.replace('record-demo', '[COLUMN_1_1]').replace('synthetic@example.test', '[EMAIL_1]')
            stage = "native workbook imports and worksheet selection"
            from pathlib import Path
            bundle = Path(getattr(sys, '_MEIPASS', Path(__file__).parent))
            fixture = bundle / 'selftest/workbook.xlsx' if getattr(sys, 'frozen', False) else bundle / 'tests/fixtures/workbook.xlsx'
            app.csv_uuid.set(False)
            assert app.add_files([str(fixture)])
            assert tuple(app.sheet_picker['values']) == ('Orders', 'Other sheet')
            app.redact()
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and not app.status.get().startswith('Done:'):
                root.update()
                time.sleep(.02)
            assert 'buyer@example.test' not in app.output.get('1.0', 'end-1c')
            assert 'synthetic-id,1001,[EMAIL_1],14999,false' in app.output.get('1.0', 'end-1c')
            app.workbook_sheet.set('Other sheet')
            app.select_workbook_sheet()
            app.redact()
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and not app.status.get().startswith('Done:'):
                root.update()
                time.sleep(.02)
            assert app.output.get('1.0', 'end-1c') == ',record,email\n,other-id,[EMAIL_1]\n'
            root.destroy()
            stage = "JSON adapter"
            assert redact_json('{"token":"fake","count":2}', ["token"])[0] == '{"token":"[REDACTED]","count":2}'
            assert redact_json('{"twocaptcha_apikey":"fake","count":2}', [], auto_sensitive=True)[0] == '{"twocaptcha_apikey":"[REDACTED]","count":2}'
            assert redact_json('{"preserve_cookies":false,"use_premade_cookies":true,"token":"fake"}', [], auto_sensitive=True)[0] == '{"preserve_cookies":false,"use_premade_cookies":true,"token":"[REDACTED]"}'
            stage = "proxy policy"
            from src.json_redactor import redact_json_result
            proxy = '{"proxy":"socks5://alice:synthetic@192.0.2.59:1080","enabled":false}'
            assert json.loads(redact_json_result(proxy).text)['proxy'] == 'socks5://[REDACTED]:[REDACTED]@192.0.2.59:1080'
            strict = CredentialEngine(CredentialPolicy(proxy_mode='strict'))
            assert '192.0.2.59' not in redact_json_result(proxy, engine=strict).text
            stage = "custom-pattern runtime"
            engine = CredentialEngine(CredentialPolicy(custom_patterns=(CustomPattern('org', r'ORG-[A-Z]{8}'),)))
            assert engine.apply_text('ORG-ABCDEFGH', engine.detect_text('ORG-ABCDEFGH')).text == '[REDACTED]'
            stage = "chat model and credentials"
            assert "synthetic-key" not in ChatAnonymizer().anonymize("twocaptcha_apikey: synthetic-key").text
            assert "synthetic@example.com" not in ChatAnonymizer().anonymize("Email synthetic@example.com").text
            stage = "large chat chunking"
            long_chat = "synthetic chat line\n" * 6200 + "Email synthetic@example.test\n"
            assert "synthetic@example.test" not in ChatAnonymizer(dedupe_lines=False).anonymize(long_chat).text
        except Exception as exc:
            if len(sys.argv) > 2:
                from pathlib import Path
                import traceback
                Path(sys.argv[2]).write_text(
                    f"Executable self-test failed at: {stage}. {type(exc).__name__}: {exc}\n"
                    + traceback.format_exc(),
                    encoding="utf-8",
                )
            sys.exit(1)
    else:
        main()
