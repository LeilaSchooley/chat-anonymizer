"""Modern Qt desktop interface for local chat and JSON redaction."""
from __future__ import annotations
import json
import queue
import threading
import re
from pathlib import Path
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QFileDialog, QFormLayout, QGroupBox, QHBoxLayout, QLabel, QComboBox, QLineEdit, QMainWindow, QMessageBox, QPlainTextEdit, QPushButton, QSplitter, QVBoxLayout, QWidget, QProgressBar, QCheckBox
from src.credentials import CredentialEngine, CredentialPolicy
from src.file_inputs import read_file_batch, read_json_batch, folder_files
from src.json_inputs import parse_inputs, format_inputs
from src.json_redactor import redact_json_documents
from src.anonymizer import ChatAnonymizer

class App(QMainWindow):
    def __init__(self, test_mode=False):
        super().__init__(); self.setWindowTitle("Chat Anonymizer"); self.resize(1180, 760); self.setAcceptDrops(True)
        self.mode=QComboBox(); self.mode.addItems(["Auto detect","JSON values under keys","JSON key names","Credentials in text / config","Chat PII"])
        self.keys=QLineEdit(); self.action=QComboBox(); self.action.addItems(["redact","block","warn","report"]); self.threshold=QLineEdit("0.7"); self.proxy=QComboBox(); self.proxy.addItems(["standard","strict"])
        self.remove_empty=QCheckBox("Remove empty lines"); self.remove_duplicates=QCheckBox("Remove duplicate lines")
        self.remove_short=QCheckBox("Remove short lines under"); self.short_limit=QLineEdit("20"); self.remove_stopwords=QCheckBox("Remove common stopwords"); self.collapse_words=QCheckBox("Collapse duplicate words")
        self.input=QPlainTextEdit(); self.output=QPlainTextEdit(); self.output.setReadOnly(True); self.progress=QProgressBar(); self.progress.setRange(0,100); self.progress.setValue(0); self.progress.setFormat("Ready"); self.status=QLabel("Paste text, open files, or drop files here. Processing stays local."); self._results=queue.Queue(); self._busy=False; self._build_ui()
        self._poll_timer=self.startTimer(100)
    def _build_ui(self):
        root=QWidget(); outer=QVBoxLayout(root); outer.setContentsMargins(18,16,18,12); title=QLabel("Chat Anonymizer"); title.setObjectName("title"); outer.addWidget(title); outer.addWidget(QLabel("Clean sensitive data locally before you share it."))
        actions=QHBoxLayout()
        for label, callback in [("Open files",self.open_files),("Open folder",self.open_folder),("Polish JSON",self.polish_json),("Redact",self.redact),("Copy output",self.copy_output),("Save output",self.save_output),("Copy settings",self.copy_settings)]:
            button=QPushButton(label); button.clicked.connect(callback); actions.addWidget(button)
        actions.addStretch(); outer.addLayout(actions)
        options=QGroupBox("Redaction settings"); form=QFormLayout(options); form.addRow("Mode",self.mode); form.addRow("JSON keys",self.keys); form.addRow("Credential action",self.action); form.addRow("Confidence",self.threshold); form.addRow("Proxy privacy",self.proxy); form.addRow("Chat cleanup",self.remove_empty); form.addRow("",self.remove_duplicates); short_row=QHBoxLayout(); short_row.addWidget(self.remove_short); short_row.addWidget(self.short_limit); short_row.addWidget(QLabel("characters")); form.addRow("",short_row); form.addRow("",self.remove_stopwords); form.addRow("",self.collapse_words); outer.addWidget(options)
        panes=QSplitter(Qt.Horizontal); panes.addWidget(self._panel("Input",self.input)); panes.addWidget(self._panel("Redacted output",self.output)); outer.addWidget(panes,1); outer.addWidget(self.progress); outer.addWidget(self.status); self.setCentralWidget(root)
        self.setStyleSheet("""
            QMainWindow { background: #f4f7fb; }
            QLabel#title { font-size: 24px; font-weight: 700; color: #142033; padding-bottom: 2px; }
            QLabel { color: #536174; }
            QGroupBox { background: #ffffff; border: 1px solid #dce4ef; border-radius: 10px; margin-top: 10px; padding: 16px 12px 12px; font-weight: 650; color: #23324a; }
            QGroupBox::title { subcontrol-origin: margin; left: 14px; padding: 0 6px; background: #f4f7fb; }
            QPushButton { background: #ffffff; color: #24344d; border: 1px solid #cbd6e5; border-radius: 7px; padding: 8px 13px; font-weight: 600; }
            QPushButton:hover { background: #edf4ff; border-color: #6c9fe8; }
            QPushButton:pressed { background: #dceaff; }
            QComboBox, QLineEdit { background: #ffffff; border: 1px solid #cbd6e5; border-radius: 6px; padding: 7px 9px; }
            QComboBox:focus, QLineEdit:focus, QPlainTextEdit:focus { border: 1px solid #4d8fe8; }
            QPlainTextEdit { font-family: Consolas; font-size: 11pt; background: #ffffff; border: 1px solid #d6dfeb; border-radius: 8px; padding: 8px; }
            QCheckBox { spacing: 7px; color: #33445d; padding: 3px 0; }
            QProgressBar { height: 16px; border: none; border-radius: 8px; background: #e3eaf3; text-align: center; color: #23324a; font-weight: 600; }
            QProgressBar::chunk { border-radius: 8px; background: #4d8fe8; }
        """)
    def _panel(self,name,editor):
        box=QGroupBox(name); layout=QVBoxLayout(box); layout.addWidget(editor); return box
    def open_files(self):
        paths,_=QFileDialog.getOpenFileNames(self,"Open files","","All files (*.*)"); self.add_files(paths) if paths else None
    def open_folder(self):
        path=QFileDialog.getExistingDirectory(self,"Open folder"); self.add_files(folder_files(path)) if path else None
    def add_files(self,paths):
        content,all_json=read_file_batch(paths,"Auto")
        if all_json: docs,_=read_json_batch(paths,"Auto"); content=format_inputs(docs); self.mode.setCurrentText("JSON values under keys")
        self.input.setPlainText(content); self.status.setText(f"Loaded {len(paths)} file(s). Review before redacting.")
    def polish_json(self):
        docs,_=parse_inputs(self.input.toPlainText()); self.input.setPlainText(format_inputs(docs)); self.status.setText("JSON combined and pretty-printed.")
    def _set_progress(self, value, label):
        self.progress.setValue(value); self.progress.setFormat(f"{value}% — {label}"); QApplication.processEvents()
    def timerEvent(self, event):
        try:
            output, count, action, error = self._results.get_nowait()
        except queue.Empty:
            return
        self._busy=False
        if error:
            QMessageBox.critical(self,"Redaction failed",error); self._set_progress(0,"Ready"); return
        self.output.setPlainText(output); self._set_progress(100,"Complete"); self.status.setText(f"Done: {count} finding(s); action: {action}.")

    def redact(self):
        if self._busy:
            self.status.setText("Redaction is still running…"); return
        text=self.input.toPlainText(); requested_mode=self.mode.currentText(); keys=[k.strip() for k in self.keys.text().split(",") if k.strip()]
        action=self.action.currentText(); threshold=self.threshold.text(); proxy=self.proxy.currentText(); remove_empty=self.remove_empty.isChecked(); remove_duplicates=self.remove_duplicates.isChecked(); remove_short=self.remove_short.isChecked(); short_limit=self.short_limit.text(); remove_stopwords=self.remove_stopwords.isChecked(); collapse_words=self.collapse_words.isChecked()
        self._busy=True; self._set_progress(10,"Reading input"); self.status.setText("Redacting in background…")
        threading.Thread(target=self._redact_worker, args=(text,requested_mode,keys,action,threshold,proxy,remove_empty,remove_duplicates,remove_short,short_limit,remove_stopwords,collapse_words), daemon=True).start()

    def _redact_worker(self, text, requested_mode, keys, action, threshold, proxy, remove_empty, remove_duplicates, remove_short, short_limit, remove_stopwords, collapse_words):
        try:
            policy=CredentialPolicy(action=action,threshold=float(threshold),proxy_mode=proxy); engine=CredentialEngine(policy); mode=requested_mode
            if mode=="Auto detect":
                try:
                    parse_inputs(text); mode = "JSON values under keys"
                except Exception:
                    # WhatsApp exports commonly contain a timestamp followed by
                    # a sender and colon; route those through the chat detector.
                    mode = "Chat PII" if any(" - " in line and ": " in line for line in text.splitlines()[:20]) else "Credentials in text / config"
            if mode=="Chat PII":
                if remove_empty or remove_duplicates or remove_short or remove_stopwords or collapse_words:
                    lines=text.splitlines(keepends=True); seen=set(); cleaned=[]
                    stopwords={"a","an","and","are","as","at","be","by","for","from","has","have","he","her","his","i","in","is","it","its","of","on","or","that","the","their","this","to","was","we","were","with","you","your"}
                    try: minimum=max(0,int(short_limit))
                    except ValueError: minimum=20
                    for line in lines:
                        if remove_empty and not line.strip(): continue
                        key=line.rstrip("\r\n")
                        if remove_short and len(key.strip()) < minimum: continue
                        if remove_duplicates and key in seen: continue
                        seen.add(key); cleaned.append(line)
                    text="".join(cleaned)
                    if remove_stopwords:
                        text="\n".join(" ".join(word for word in line.split() if word.lower().strip(".,!?;:") not in stopwords) for line in text.splitlines())
                    if collapse_words:
                        text=re.sub(r"\b([A-Za-z]+)(?:\s+\1\b)+", r"\1", text, flags=re.IGNORECASE)
                result=ChatAnonymizer(dedupe_lines=False,credential_policy=policy).anonymize(text); output=result.text; count=len(result.entities_found)
            elif mode=="Credentials in text / config": result=engine.apply_text(text,engine.detect_text(text,source="config")); output=result.text; count=len(result.findings)
            else: result=redact_json_documents(text,keys,key_names=mode=="JSON key names",auto_sensitive=True,engine=engine); output=result.text; count=len(result.findings)
            self._results.put((output,count,policy.action,None))
        except Exception as exc: self._results.put((None,0,action,str(exc)))
    def copy_output(self): self.clipboard().setText(self.output.toPlainText())
    def copy_settings(self):
        data={"mode":self.mode.currentText(),"keys":self.keys.text(),"action":self.action.currentText(),"threshold":self.threshold.text(),"proxy_mode":self.proxy.currentText()}; self.clipboard().setText(json.dumps(data,indent=2)); self.status.setText("Settings copied; input and output were not copied.")
    def save_output(self):
        path,_=QFileDialog.getSaveFileName(self,"Save output","","Text (*.txt);;JSON (*.json)");
        if path: Path(path).write_text(self.output.toPlainText(),encoding="utf-8"); self.status.setText(f"Saved to {path}")
    def dragEnterEvent(self,event): event.acceptProposedAction() if event.mimeData().hasUrls() else event.ignore()
    def dropEvent(self,event): self.add_files([url.toLocalFile() for url in event.mimeData().urls()]); event.acceptProposedAction()

def run_self_test():
    import time
    app=QApplication.instance() or QApplication([]); window=App(test_mode=True); window.input.setPlainText('{"twocaptcha_apikey":"short","count":2}'); window.redact()
    deadline=time.monotonic()+5
    while time.monotonic()<deadline and not window.output.toPlainText(): app.processEvents(); time.sleep(0.02)
    assert json.loads(window.output.toPlainText())=={"twocaptcha_apikey":"[REDACTED]","count":2}; window.close()
def main():
    app=QApplication([]); window=App(); window.show(); app.exec()
