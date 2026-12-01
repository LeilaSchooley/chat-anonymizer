"""Desktop GUI for local-only chat anonymization."""

from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from src.file_processing import FileProcessingError, SUPPORTED_SUFFIXES, process_file

try:  # Installed with the project; keeping the fallback makes source checkout usable.
    from tkinterdnd2 import DND_FILES, TkinterDnD
except ImportError:  # pragma: no cover - depends on the local desktop install
    DND_FILES = None
    TkinterDnD = None


class ChatAnonymizerApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root, self.path, self.last_output = root, None, None
        self.events: queue.Queue = queue.Queue()
        self.mode = tk.StringVar(value="anonymize")
        self.keyword = tk.StringVar()
        self.case_sensitive = tk.BooleanVar()
        self.whole_word = tk.BooleanVar(value=True)
        root.title("Chat Anonymizer")
        root.minsize(560, 440)
        root.columnconfigure(0, weight=1)
        frame = ttk.Frame(root, padding=22)
        frame.grid(sticky="nsew")
        frame.columnconfigure(0, weight=1)
        ttk.Label(frame, text="Chat Anonymizer", font=("Segoe UI", 20, "bold")).grid(sticky="w")
        ttk.Label(frame, text="Files stay on this computer. Originals are never changed.").grid(sticky="w", pady=(0, 14))
        modes = ttk.Frame(frame)
        modes.grid(sticky="w", pady=(0, 10))
        ttk.Radiobutton(modes, text="Anonymize", variable=self.mode, value="anonymize", command=self._refresh).grid(row=0, column=0, padx=(0, 16))
        ttk.Radiobutton(modes, text="Remove Keyword", variable=self.mode, value="keyword-removed", command=self._refresh).grid(row=0, column=1)
        self.drop = ttk.Label(frame, text="Drop chat file here\n\nor click to choose a file", anchor="center", relief="solid", padding=42)
        self.drop.grid(sticky="ew", pady=8)
        self.drop.bind("<Button-1>", lambda _event: self.choose_file())
        if DND_FILES:
            self.drop.drop_target_register(DND_FILES)
            self.drop.dnd_bind("<<Drop>>", self._drop_file)
            self.drop.dnd_bind("<<DropEnter>>", self._drop_enter)
            self.drop.dnd_bind("<<DropLeave>>", lambda _event: self._selected_label())
        self.drop.bind("<Enter>", lambda _event: self.drop.configure(text="Click to choose a chat file"))
        self.drop.bind("<Leave>", lambda _event: self._selected_label())
        self.details = ttk.Label(frame, text="No file selected")
        self.details.grid(sticky="w", pady=(0, 8))
        self.keyword_frame = ttk.Frame(frame)
        ttk.Label(self.keyword_frame, text="Keyword:").grid(row=0, column=0, sticky="w")
        ttk.Entry(self.keyword_frame, textvariable=self.keyword, width=36).grid(row=0, column=1, padx=(8, 0))
        ttk.Checkbutton(self.keyword_frame, text="Case sensitive", variable=self.case_sensitive).grid(row=1, column=0, columnspan=2, sticky="w")
        ttk.Checkbutton(self.keyword_frame, text="Whole word only", variable=self.whole_word).grid(row=2, column=0, columnspan=2, sticky="w")
        self.status = tk.StringVar(value="Ready")
        ttk.Label(frame, textvariable=self.status).grid(sticky="w", pady=(14, 6))
        buttons = ttk.Frame(frame); buttons.grid(sticky="w")
        self.process_button = ttk.Button(buttons, text="Anonymize", command=self.process)
        self.process_button.grid(row=0, column=0, padx=(0, 8))
        self.folder_button = ttk.Button(buttons, text="Open output folder", command=self.open_folder, state="disabled")
        self.folder_button.grid(row=0, column=1)
        self.output_button = ttk.Button(buttons, text="Open output", command=self.open_output, state="disabled")
        self.output_button.grid(row=0, column=2, padx=(8, 0))
        self._refresh(); root.after(100, self._poll)

    def _refresh(self) -> None:
        keyword_mode = self.mode.get() == "keyword-removed"
        if keyword_mode: self.keyword_frame.grid(sticky="w", pady=6)
        else: self.keyword_frame.grid_remove()
        self.process_button.configure(text="Remove Keyword" if keyword_mode else "Anonymize")

    def _selected_label(self) -> None:
        self.drop.configure(text=(f"Selected: {self.path.name}" if self.path else "Drop chat file here\n\nor click to choose a file"))

    def choose_file(self) -> None:
        path = filedialog.askopenfilename(filetypes=[("Chat exports", "*.txt *.chat *.log *.csv")])
        if path: self.set_file(Path(path))

    def _drop_enter(self, _event) -> str:
        self.drop.configure(text="Release to process")
        return "copy"

    def _drop_file(self, event) -> str:
        paths = self.root.tk.splitlist(event.data)
        if paths:
            self.set_file(Path(paths[0]))
        return "copy"

    def set_file(self, path: Path) -> None:
        if path.suffix.lower() not in SUPPORTED_SUFFIXES:
            self.status.set("Unsupported file type."); return
        self.path = path; self.details.configure(text=f"Selected: {path.name}  •  {path.suffix[1:].upper()} text")
        self._selected_label(); self.status.set("Ready")

    def process(self) -> None:
        if not self.path: self.status.set("Choose a chat export first."); return
        if self.mode.get() == "keyword-removed" and not self.keyword.get(): self.status.set("Enter a keyword to remove."); return
        self.process_button.configure(state="disabled"); self.status.set("Processing locally…")
        args = dict(operation=self.mode.get(), keyword=self.keyword.get(), case_sensitive=self.case_sensitive.get(), whole_word=self.whole_word.get())
        threading.Thread(target=self._worker, args=(self.path, args), daemon=True).start()

    def _worker(self, path: Path, args: dict) -> None:
        try: self.events.put(("done", process_file(path, **args)))
        except (FileProcessingError, OSError) as exc: self.events.put(("error", str(exc)))
        except Exception: self.events.put(("error", "Processing failed. Check the export and try again."))

    def _poll(self) -> None:
        try:
            kind, value = self.events.get_nowait()
            self.process_button.configure(state="normal")
            if kind == "done":
                self.last_output = value.output_path; self.folder_button.configure(state="normal")
                self.output_button.configure(state="normal")
                self.status.set(f"Done — {value.replacements} replacement(s). Saved: {value.output_path.name}")
            else: self.status.set(value)
        except queue.Empty: pass
        self.root.after(100, self._poll)

    def open_folder(self) -> None:
        if self.last_output:
            if sys.platform == "win32": os.startfile(self.last_output.parent)  # type: ignore[attr-defined]
            elif sys.platform == "darwin": subprocess.run(["open", str(self.last_output.parent)], check=False)
            else: subprocess.run(["xdg-open", str(self.last_output.parent)], check=False)

    def open_output(self) -> None:
        if self.last_output:
            if sys.platform == "win32": os.startfile(self.last_output)  # type: ignore[attr-defined]
            elif sys.platform == "darwin": subprocess.run(["open", str(self.last_output)], check=False)
            else: subprocess.run(["xdg-open", str(self.last_output)], check=False)


def main() -> None:
    root = TkinterDnD.Tk() if TkinterDnD else tk.Tk()
    ChatAnonymizerApp(root); root.mainloop()


if __name__ == "__main__": main()
