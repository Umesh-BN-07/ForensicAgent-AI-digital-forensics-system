import os
import threading
import webbrowser
from tkinter import messagebox

import customtkinter as ctk
import requests


API_BASE = "http://127.0.0.1:5000/api/deleted-files"


class DeletedFilesPage(ctk.CTkFrame):
    """Deleted Files page for the ForensicAgent CustomTkinter GUI."""

    def __init__(self, parent, **kwargs):
        super().__init__(
            parent, fg_color="#0B1220", corner_radius=0, **kwargs
        )
        self.files = []
        self.is_busy = False
        self.last_report_path = None
        self.last_report_url = None

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        self._build_header()
        self._build_toolbar()
        self._build_results_area()
        self._build_status_bar()

    # -------------------- UI --------------------

    def _build_header(self):
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", padx=24, pady=(22, 8))
        header.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            header, text="Deleted Files Recovery",
            font=("Segoe UI", 25, "bold"), text_color="#F8FAFC", anchor="w"
        ).grid(row=0, column=0, sticky="w")

        ctk.CTkLabel(
            header,
            text="Scan accessible Recycle Bin entries, recover files, analyze evidence, and generate a PDF report.",
            font=("Segoe UI", 12), text_color="#94A3B8", anchor="w",
            justify="left", wraplength=850
        ).grid(row=1, column=0, sticky="w", pady=(6, 0))

    def _build_toolbar(self):
        toolbar = ctk.CTkFrame(
            self, fg_color="#111C2E", corner_radius=12,
            border_width=1, border_color="#263449"
        )
        toolbar.grid(row=1, column=0, sticky="ew", padx=24, pady=(8, 12))
        toolbar.grid_columnconfigure(3, weight=1)

        self.scan_button = ctk.CTkButton(
            toolbar, text="Scan Deleted Files", height=40, width=170,
            corner_radius=8, fg_color="#2563EB", hover_color="#1D4ED8",
            text_color="#FFFFFF", font=("Segoe UI", 12, "bold"),
            command=self.scan_deleted_files
        )
        self.scan_button.grid(row=0, column=0, padx=(14, 8), pady=14)

        self.auto_recovery_button = ctk.CTkButton(
            toolbar, text="Start Automatic Recovery & Analysis",
            height=40, width=280, corner_radius=8,
            fg_color="#16A34A", hover_color="#15803D",
            text_color="#FFFFFF", font=("Segoe UI", 12, "bold"),
            command=self.start_auto_investigation
        )
        self.auto_recovery_button.grid(row=0, column=1, padx=8, pady=14)

        self.open_report_button = ctk.CTkButton(
            toolbar, text="Open Last PDF Report", height=40, width=190,
            corner_radius=8, fg_color="#334155", hover_color="#475569",
            text_color="#FFFFFF", font=("Segoe UI", 12, "bold"),
            command=self.open_last_report, state="disabled"
        )
        self.open_report_button.grid(row=0, column=2, padx=8, pady=14)

        self.progress_label = ctk.CTkLabel(
            toolbar, text="Ready", text_color="#94A3B8",
            font=("Segoe UI", 11)
        )
        self.progress_label.grid(row=0, column=3, padx=14, pady=14, sticky="e")

    def _build_results_area(self):
        self.results_frame = ctk.CTkScrollableFrame(
            self, fg_color="#0F172A", corner_radius=12,
            border_width=1, border_color="#263449"
        )
        self.results_frame.grid(
            row=2, column=0, sticky="nsew", padx=24, pady=(0, 12)
        )
        self.results_frame.grid_columnconfigure(0, weight=1)
        self._show_empty_state(
            "No scan results yet",
            "Click 'Scan Deleted Files' to list entries found in accessible Windows Recycle Bins."
        )

    def _build_status_bar(self):
        self.status_label = ctk.CTkLabel(
            self, text="Backend: http://127.0.0.1:5000",
            text_color="#64748B", font=("Segoe UI", 10), anchor="w"
        )
        self.status_label.grid(row=3, column=0, sticky="ew", padx=26, pady=(0, 12))

    def _clear_results(self):
        for widget in self.results_frame.winfo_children():
            widget.destroy()

    def _show_empty_state(self, title, description):
        self._clear_results()
        panel = ctk.CTkFrame(self.results_frame, fg_color="transparent")
        panel.grid(row=0, column=0, sticky="ew", padx=12, pady=55)
        panel.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(
            panel, text=title, font=("Segoe UI", 18, "bold"),
            text_color="#E2E8F0"
        ).grid(row=0, column=0, pady=(0, 8))
        ctk.CTkLabel(
            panel, text=description, font=("Segoe UI", 12),
            text_color="#94A3B8", wraplength=700, justify="center"
        ).grid(row=1, column=0)

    def _set_busy(self, busy, message=None):
        self.is_busy = busy
        state = "disabled" if busy else "normal"
        self.scan_button.configure(state=state)
        self.auto_recovery_button.configure(state=state)
        self.progress_label.configure(
            text=message or ("Working..." if busy else "Ready"),
            text_color="#FBBF24" if busy else "#94A3B8"
        )

    # -------------------- Scan --------------------

    def scan_deleted_files(self):
        if self.is_busy:
            return
        self._set_busy(True, "Scanning Recycle Bin...")
        self.status_label.configure(text="Scanning accessible Recycle Bin entries...")
        threading.Thread(target=self._scan_worker, daemon=True).start()

    def _scan_worker(self):
        try:
            response = requests.post(f"{API_BASE}/scan", json={}, timeout=180)
            data = response.json()
            if not response.ok or not data.get("success", False):
                raise RuntimeError(data.get("error", f"Request failed ({response.status_code})"))
            self.after(0, lambda: self._display_scan_results(data.get("files", [])))
        except Exception as error:
            message = str(error)
            self.after(0, lambda: self._show_request_error("Scan Failed", message))

    def _display_scan_results(self, files):
        self.files = files or []
        self._set_busy(False, f"{len(self.files)} entries found")
        self.status_label.configure(text=f"Scan complete — {len(self.files)} entries discovered.")
        self._clear_results()

        if not self.files:
            self._show_empty_state(
                "No deleted-file entries found",
                "No accessible Recycle Bin metadata entries were found."
            )
            return

        summary = ctk.CTkFrame(self.results_frame, fg_color="#111C2E", corner_radius=10)
        summary.grid(row=0, column=0, sticky="ew", padx=8, pady=(8, 12))
        recoverable_count = sum(1 for item in self.files if item.get("recoverable"))

        ctk.CTkLabel(
            summary, text=f"Discovered: {len(self.files)}",
            text_color="#E2E8F0", font=("Segoe UI", 12, "bold")
        ).pack(side="left", padx=16, pady=12)
        ctk.CTkLabel(
            summary, text=f"Recoverable entries: {recoverable_count}",
            text_color="#4ADE80", font=("Segoe UI", 12, "bold")
        ).pack(side="left", padx=16, pady=12)

        for index, item in enumerate(self.files, start=1):
            self._create_file_card(index, item, row=index)

    def _create_file_card(self, index, item, row):
        card = ctk.CTkFrame(
            self.results_frame, fg_color="#111C2E", corner_radius=10,
            border_width=1, border_color="#263449"
        )
        card.grid(row=row, column=0, sticky="ew", padx=8, pady=6)
        card.grid_columnconfigure(0, weight=1)

        original_path = item.get("original_path") or "Unknown path"
        size = item.get("file_size", 0)
        deleted_time = item.get("deleted_time") or "Unknown"
        recoverable = bool(item.get("recoverable"))

        ctk.CTkLabel(
            card, text=f"{index}. {os.path.basename(original_path) or original_path}",
            font=("Segoe UI", 14, "bold"), text_color="#F8FAFC", anchor="w"
        ).grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 4))

        ctk.CTkLabel(
            card, text=f"Original path: {original_path}",
            font=("Segoe UI", 11), text_color="#CBD5E1", anchor="w",
            wraplength=900, justify="left"
        ).grid(row=1, column=0, sticky="ew", padx=14, pady=3)

        ctk.CTkLabel(
            card, text=f"Size: {size:,} bytes   |   Deleted: {deleted_time}",
            font=("Segoe UI", 10), text_color="#94A3B8", anchor="w"
        ).grid(row=2, column=0, sticky="ew", padx=14, pady=(2, 8))

        ctk.CTkLabel(
            card,
            text="AVAILABLE IN HARD DISK" if recoverable else "DATA FILE NOT FOUND",
            text_color="#4ADE80" if recoverable else "#F87171",
            font=("Segoe UI", 10, "bold")
        ).grid(row=0, column=1, padx=14, pady=10)

        if recoverable:
            btn_frame = ctk.CTkFrame(card, fg_color="transparent")
            btn_frame.grid(row=1, column=1, rowspan=2, padx=14, pady=8)

            recover_btn = ctk.CTkButton(
                btn_frame, text="Recover & Analyze", height=34, width=170,
                corner_radius=8, fg_color="#16A34A", hover_color="#15803D",
                font=("Segoe UI", 11, "bold"),
                command=lambda current=item, frame=btn_frame: self.recover_one(current, frame)
            )
            recover_btn.pack(side="top", pady=(0, 4))

    # -------------------- Individual recovery --------------------

    def recover_one(self, item, btn_frame=None):
        if self.is_busy:
            return
        source_path = item.get("data_file")
        original_path = item.get("original_path")
        if not source_path or not original_path:
            messagebox.showerror("Recovery Error", "The source file or original path is missing.")
            return

        self._set_busy(True, "Recovering and analyzing...")
        threading.Thread(
            target=self._recover_one_worker,
            args=(source_path, original_path, btn_frame),
            daemon=True
        ).start()

    def _recover_one_worker(self, source_path, original_path, btn_frame=None):
        try:
            response = requests.post(
                f"{API_BASE}/recover-analyze",
                json={"source_path": source_path, "original_path": original_path},
                timeout=180
            )
            data = response.json()
            if not response.ok or not data.get("success", False):
                raise RuntimeError(data.get("error", f"Request failed ({response.status_code})"))
            self.after(0, lambda: self._show_individual_result(data, btn_frame))
        except Exception as error:
            message = str(error)
            self.after(0, lambda: self._show_request_error("Recovery Failed", message))

    def _show_individual_result(self, data, btn_frame=None):
        self._set_busy(False, "Recovery complete")
        recovered_path = data.get("recovered_path")
        wrapped = data.get("analysis") or {}
        details = wrapped.get("analysis") or {}
        text = (
            f"Original file:\n{data.get('original_path', '-')}\n\n"
            f"Recovered file:\n{recovered_path or '-'}\n\n"
            f"SHA-256:\n{data.get('sha256', '-')}\n\n"
            f"File type: {wrapped.get('file_type', '-')}\n"
            f"Analysis status: {details.get('status', '-')}\n"
            f"Risk: {details.get('risk', '-')}\n"
            f"Score: {details.get('score', '-')}\n\n"
            f"Details:\n{details}"
        )
        messagebox.showinfo("Recovery and Analysis Result", text)

        # Add an "Open File" button to the file card once recovery succeeds.
        if recovered_path and btn_frame and btn_frame.winfo_exists():
            ctk.CTkButton(
                btn_frame,
                text="Open File",
                height=34,
                width=170,
                corner_radius=8,
                fg_color="#0F4C81",
                hover_color="#1565A8",
                font=("Segoe UI", 11, "bold"),
                command=lambda p=recovered_path: self._open_recovered_file(p),
            ).pack(side="top", pady=(0, 0))

    # -------------------- Automatic investigation --------------------

    def start_auto_investigation(self):
        if self.is_busy:
            return

        confirmed = messagebox.askyesno(
            "Start Automatic Investigation",
            "This will scan accessible Windows Recycle Bin entries, recover eligible files, "
            "analyze supported files, and generate a PDF report. Continue?"
        )
        if not confirmed:
            return

        self._set_busy(True, "Automatic investigation running...")
        self.status_label.configure(text="Automatic recovery and analysis is running. Please wait...")
        threading.Thread(target=self._auto_investigation_worker, daemon=True).start()

    def _auto_investigation_worker(self):
        try:
            response = requests.post(
                f"{API_BASE}/auto-investigate", json={}, timeout=600
            )
            try:
                data = response.json()
            except ValueError:
                raise RuntimeError(
                    f"Backend returned a non-JSON response (HTTP {response.status_code})."
                )

            if not response.ok or not data.get("success", False):
                raise RuntimeError(data.get("error", f"Request failed ({response.status_code})"))

            self.after(0, lambda: self._show_auto_investigation_result(data))
        except Exception as error:
            message = str(error)
            self.after(0, lambda: self._show_request_error("Automatic Investigation Failed", message))

    def _show_auto_investigation_result(self, data):
        self._set_busy(False, "Investigation complete")
        summary = data.get("summary") or {}
        report = data.get("report") or {}

        self.last_report_path = report.get("path")
        self.last_report_url = report.get("url")
        if self.last_report_path or self.last_report_url:
            self.open_report_button.configure(state="normal")

        self.status_label.configure(
            text=f"Case {data.get('case_id', '-')} completed — recovered {summary.get('recovered', 0)} files."
        )

        message = (
            "Automatic investigation completed.\n\n"
            f"Case ID: {data.get('case_id', '-')}\n"
            f"Discovered: {summary.get('discovered', 0)}\n"
            f"Recoverable: {summary.get('recoverable', 0)}\n"
            f"Recovered: {summary.get('recovered', 0)}\n"
            f"Analyzed: {summary.get('analyzed', 0)}\n"
            f"Failed or skipped: {summary.get('failed', 0)}\n\n"
            f"PDF report:\n{self.last_report_path or self.last_report_url or 'Not supplied'}"
        )
        messagebox.showinfo("Investigation Complete", message)

        # Refresh the list after the result dialog closes.
        self.scan_deleted_files()

    # -------------------- Open recovered file --------------------

    def _open_recovered_file(self, recovered_path):
        """Open *recovered_path* using the OS default application."""
        if not recovered_path or not os.path.isfile(recovered_path):
            messagebox.showerror(
                "File Not Found",
                f"Cannot open the file — it no longer exists at:\n{recovered_path}",
            )
            return
        try:
            if os.name == "nt":
                os.startfile(os.path.abspath(recovered_path))
            else:
                import subprocess as _sp
                opener = (
                    "open"
                    if hasattr(os, "uname") and os.uname().sysname == "Darwin"
                    else "xdg-open"
                )
                _sp.Popen([opener, os.path.abspath(recovered_path)])
        except Exception as error:
            messagebox.showerror(
                "Could Not Open File",
                f"An error occurred while opening the file:\n{error}",
            )

    # -------------------- Report opening --------------------

    def open_last_report(self):
        report_path = self.last_report_path
        report_url = self.last_report_url

        if report_path and os.path.isfile(report_path):
            try:
                os.startfile(os.path.abspath(report_path))
                return
            except (AttributeError, OSError):
                webbrowser.open(
                    "file:///" + os.path.abspath(report_path).replace("\\", "/")
                )
                return

        if report_url:
            webbrowser.open(report_url)
            return

        messagebox.showwarning(
            "Report Not Available",
            "The report path is missing or the PDF does not exist. Check the path returned by the backend."
        )

    # -------------------- Common errors --------------------

    def _show_request_error(self, title, error_message):
        self._set_busy(False, "Request failed")
        self.status_label.configure(text=f"{title}: {error_message}")
        messagebox.showerror(title, error_message)