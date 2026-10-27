import os
import re
import threading
import queue
import json
import customtkinter as ctk
from PIL import Image

try:
    from api import login_investigator, register_investigator
except ImportError:
    import sys
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from api import login_investigator, register_investigator


# Theme Colors matching ForensicAgent
BG = "#0B1120"
PANEL = "#111C31"
CARD = "#111827"
BORDER = "#26364F"
TEXT = "#F1F5F9"
MUTED = "#94A3B8"
BLUE = "#3B82F6"
BLUE_HOVER = "#2563EB"
CYAN = "#22D3EE"
GREEN = "#34D399"
RED = "#F87171"
INPUT_BG = "#0D1526"

EMAIL_REGEX = re.compile(r"^[\w\.-]+@[\w\.-]+\.\w+$")
CACHE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".auth_cache.json")


class LoginPage(ctk.CTkFrame):
    """
    Modern cybersecurity-themed Login & Registration page for ForensicAgent.
    Handles credential validation, password masking toggle, demo auto-fill,
    and calls on_login_success upon authentication.
    """

    def __init__(self, master, on_login_success=None, **kwargs):
        super().__init__(master, fg_color=BG, corner_radius=0, **kwargs)
        self.on_login_success = on_login_success
        self.mode = "login"  # 'login' or 'register'
        self.password_visible = False
        self.reg_password_visible = False

        self.ui_queue = queue.Queue()
        self._poll_ui_queue()

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self._build_ui()
        self._load_cached_email()

    def _poll_ui_queue(self):
        try:
            while True:
                task = self.ui_queue.get_nowait()
                task()
        except queue.Empty:
            pass
        except Exception:
            pass

        try:
            if self.winfo_exists():
                self.after(50, self._poll_ui_queue)
        except Exception:
            pass

    def post_ui(self, fn):
        self.ui_queue.put(fn)


    def _build_ui(self):
        # Outer scrollable frame to ensure responsiveness on small resolutions
        self.scroll = ctk.CTkScrollableFrame(self, fg_color=BG)
        self.scroll.grid(row=0, column=0, sticky="nsew", padx=20, pady=20)
        self.scroll.grid_columnconfigure(0, weight=1)

        # Centered Login Card
        self.card = ctk.CTkFrame(
            self.scroll,
            fg_color=PANEL,
            corner_radius=24,
            border_width=1,
            border_color=BORDER,
            width=520
        )
        self.card.grid(row=0, column=0, pady=(30, 40), padx=20)
        self.card.grid_columnconfigure(0, weight=1)

        # ---------------- Brand & Header ----------------
        brand_frame = ctk.CTkFrame(self.card, fg_color="transparent")
        brand_frame.pack(fill="x", padx=40, pady=(32, 10))

        logo_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "assets", "logo.png")
        if os.path.exists(logo_path):
            try:
                logo_img = ctk.CTkImage(
                    light_image=Image.open(logo_path),
                    dark_image=Image.open(logo_path),
                    size=(180, 180)
                )
                icon = ctk.CTkLabel(brand_frame, text="", image=logo_img)
                icon.pack(pady=(0, 10))
            except Exception:
                icon = ctk.CTkLabel(brand_frame, text="◈", text_color=CYAN, font=("Segoe UI", 48, "bold"))
                icon.pack(pady=(0, 6))
        else:
            icon = ctk.CTkLabel(brand_frame, text="◈", text_color=CYAN, font=("Segoe UI", 48, "bold"))
            icon.pack(pady=(0, 6))

        title = ctk.CTkLabel(
            brand_frame,
            text="FORENSIC AGENT",
            text_color=TEXT,
            font=("Segoe UI", 24, "bold")
        )
        title.pack()

        subtitle = ctk.CTkLabel(
            brand_frame,
            text="AI AGENT FOR AUTOMATED DIGITAL FORENSICS INVESTIGATION",
            text_color=CYAN,
            font=("Segoe UI", 10, "bold")
        )
        subtitle.pack(pady=(2, 6))

        portal_badge = ctk.CTkLabel(
            brand_frame,
            text="SECURE INVESTIGATOR ACCESS",
            text_color=MUTED,
            font=("Segoe UI", 9, "bold")
        )
        portal_badge.pack()

        # ---------------- Mode Toggle (Tabs) ----------------
        self.tab_container = ctk.CTkFrame(self.card, fg_color="#0A111F", corner_radius=12, height=44)
        self.tab_container.pack(fill="x", padx=40, pady=(16, 16))
        self.tab_container.grid_columnconfigure((0, 1), weight=1)

        self.btn_tab_login = ctk.CTkButton(
            self.tab_container,
            text="Investigator Sign In",
            fg_color=BLUE,
            hover_color=BLUE_HOVER,
            text_color="#FFFFFF",
            corner_radius=10,
            font=("Segoe UI", 12, "bold"),
            height=36,
            command=self._switch_to_login
        )
        self.btn_tab_login.grid(row=0, column=0, padx=4, pady=4, sticky="ew")

        self.btn_tab_register = ctk.CTkButton(
            self.tab_container,
            text="Register New Account",
            fg_color="transparent",
            hover_color="#1E293B",
            text_color=MUTED,
            corner_radius=10,
            font=("Segoe UI", 12, "bold"),
            height=36,
            command=self._switch_to_register
        )
        self.btn_tab_register.grid(row=0, column=1, padx=4, pady=4, sticky="ew")

        # ---------------- Status/Error Label ----------------
        self.status_label = ctk.CTkLabel(
            self.card,
            text="",
            text_color=RED,
            font=("Segoe UI", 11, "bold"),
            wraplength=420,
            justify="center"
        )
        self.status_label.pack(fill="x", padx=40, pady=(0, 6))

        # ---------------- Form Container ----------------
        self.form_frame = ctk.CTkFrame(self.card, fg_color="transparent")
        self.form_frame.pack(fill="x", padx=40, pady=(0, 28))
        self.form_frame.grid_columnconfigure(0, weight=1)

        self._build_login_form()

    # ---------------- Login Form ----------------
    def _build_login_form(self):
        for w in self.form_frame.winfo_children():
            w.destroy()

        # Email field
        lbl_email = ctk.CTkLabel(
            self.form_frame,
            text="INVESTIGATOR EMAIL",
            text_color=MUTED,
            font=("Segoe UI", 10, "bold")
        )
        lbl_email.grid(row=0, column=0, sticky="w", pady=(4, 2))

        self.entry_email = ctk.CTkEntry(
            self.form_frame,
            height=44,
            corner_radius=10,
            fg_color=INPUT_BG,
            border_color=BORDER,
            text_color=TEXT,
            placeholder_text="e.g. investigator@forensic.ai",
            placeholder_text_color="#475569",
            font=("Segoe UI", 13)
        )
        self.entry_email.grid(row=1, column=0, sticky="ew", pady=(0, 14))
        self.entry_email.bind("<Return>", lambda event: self.entry_password.focus_set())

        # Password field
        lbl_pwd = ctk.CTkLabel(
            self.form_frame,
            text="PASSPHRASE / PASSWORD",
            text_color=MUTED,
            font=("Segoe UI", 10, "bold")
        )
        lbl_pwd.grid(row=2, column=0, sticky="w", pady=(0, 2))

        pwd_row = ctk.CTkFrame(self.form_frame, fg_color="transparent")
        pwd_row.grid(row=3, column=0, sticky="ew", pady=(0, 8))
        pwd_row.grid_columnconfigure(0, weight=1)

        self.entry_password = ctk.CTkEntry(
            pwd_row,
            height=44,
            corner_radius=10,
            fg_color=INPUT_BG,
            border_color=BORDER,
            text_color=TEXT,
            show="*",
            placeholder_text="Enter your secure password",
            placeholder_text_color="#475569",
            font=("Segoe UI", 13)
        )
        self.entry_password.grid(row=0, column=0, sticky="ew", padx=(0, 8))
        self.entry_password.bind("<Return>", lambda event: self._handle_login())

        self.btn_toggle_pwd = ctk.CTkButton(
            pwd_row,
            text="👁 Show",
            width=70,
            height=44,
            corner_radius=10,
            fg_color="#1E293B",
            hover_color="#334155",
            text_color=MUTED,
            font=("Segoe UI", 11, "bold"),
            command=self._toggle_password_visibility
        )
        self.btn_toggle_pwd.grid(row=0, column=1)

        # Remember me checkbox
        self.remember_var = ctk.BooleanVar(value=True)
        self.chk_remember = ctk.CTkCheckBox(
            self.form_frame,
            text="Remember investigator email on this station",
            variable=self.remember_var,
            text_color=MUTED,
            font=("Segoe UI", 11),
            fg_color=BLUE,
            hover_color=BLUE_HOVER,
            corner_radius=6,
            checkbox_height=20,
            checkbox_width=20
        )
        self.chk_remember.grid(row=4, column=0, sticky="w", pady=(4, 16))

        # Sign In Submit Button
        self.btn_submit = ctk.CTkButton(
            self.form_frame,
            text="Sign In to Forensic Workspace  ➔",
            height=48,
            corner_radius=12,
            fg_color=BLUE,
            hover_color=BLUE_HOVER,
            text_color="#FFFFFF",
            font=("Segoe UI", 14, "bold"),
            command=self._handle_login
        )
        self.btn_submit.grid(row=5, column=0, sticky="ew", pady=(4, 8))

    # ---------------- Register Form ----------------
    def _build_register_form(self):
        for w in self.form_frame.winfo_children():
            w.destroy()

        # Name field
        lbl_name = ctk.CTkLabel(
            self.form_frame,
            text="FULL NAME",
            text_color=MUTED,
            font=("Segoe UI", 10, "bold")
        )
        lbl_name.grid(row=0, column=0, sticky="w", pady=(2, 2))

        self.entry_reg_name = ctk.CTkEntry(
            self.form_frame,
            height=40,
            corner_radius=10,
            fg_color=INPUT_BG,
            border_color=BORDER,
            text_color=TEXT,
            placeholder_text="e.g. John Doe",
            placeholder_text_color="#475569",
            font=("Segoe UI", 12)
        )
        self.entry_reg_name.grid(row=1, column=0, sticky="ew", pady=(0, 10))

        # Email field
        lbl_email = ctk.CTkLabel(
            self.form_frame,
            text="INVESTIGATOR EMAIL",
            text_color=MUTED,
            font=("Segoe UI", 10, "bold")
        )
        lbl_email.grid(row=2, column=0, sticky="w", pady=(0, 2))

        self.entry_reg_email = ctk.CTkEntry(
            self.form_frame,
            height=40,
            corner_radius=10,
            fg_color=INPUT_BG,
            border_color=BORDER,
            text_color=TEXT,
            placeholder_text="e.g. jdoe@forensic.ai",
            placeholder_text_color="#475569",
            font=("Segoe UI", 12)
        )
        self.entry_reg_email.grid(row=3, column=0, sticky="ew", pady=(0, 10))

        # Role field
        lbl_role = ctk.CTkLabel(
            self.form_frame,
            text="UNIT / ROLE",
            text_color=MUTED,
            font=("Segoe UI", 10, "bold")
        )
        lbl_role.grid(row=4, column=0, sticky="w", pady=(0, 2))

        self.entry_reg_role = ctk.CTkEntry(
            self.form_frame,
            height=40,
            corner_radius=10,
            fg_color=INPUT_BG,
            border_color=BORDER,
            text_color=TEXT,
            placeholder_text="e.g. Cyber Forensics Examiner",
            placeholder_text_color="#475569",
            font=("Segoe UI", 12)
        )
        self.entry_reg_role.grid(row=5, column=0, sticky="ew", pady=(0, 10))

        # Password field
        lbl_pwd = ctk.CTkLabel(
            self.form_frame,
            text="PASSPHRASE (MIN 6 CHARACTERS)",
            text_color=MUTED,
            font=("Segoe UI", 10, "bold")
        )
        lbl_pwd.grid(row=6, column=0, sticky="w", pady=(0, 2))

        pwd_row = ctk.CTkFrame(self.form_frame, fg_color="transparent")
        pwd_row.grid(row=7, column=0, sticky="ew", pady=(0, 10))
        pwd_row.grid_columnconfigure(0, weight=1)

        self.entry_reg_password = ctk.CTkEntry(
            pwd_row,
            height=40,
            corner_radius=10,
            fg_color=INPUT_BG,
            border_color=BORDER,
            text_color=TEXT,
            show="*",
            placeholder_text="Create secure passphrase",
            placeholder_text_color="#475569",
            font=("Segoe UI", 12)
        )
        self.entry_reg_password.grid(row=0, column=0, sticky="ew", padx=(0, 8))

        self.btn_reg_toggle_pwd = ctk.CTkButton(
            pwd_row,
            text="👁 Show",
            width=70,
            height=40,
            corner_radius=10,
            fg_color="#1E293B",
            hover_color="#334155",
            text_color=MUTED,
            font=("Segoe UI", 11, "bold"),
            command=self._toggle_reg_password_visibility
        )
        self.btn_reg_toggle_pwd.grid(row=0, column=1)

        # Confirm Password
        lbl_confirm = ctk.CTkLabel(
            self.form_frame,
            text="CONFIRM PASSPHRASE",
            text_color=MUTED,
            font=("Segoe UI", 10, "bold")
        )
        lbl_confirm.grid(row=8, column=0, sticky="w", pady=(0, 2))

        self.entry_reg_confirm = ctk.CTkEntry(
            self.form_frame,
            height=40,
            corner_radius=10,
            fg_color=INPUT_BG,
            border_color=BORDER,
            text_color=TEXT,
            show="*",
            placeholder_text="Re-enter password",
            placeholder_text_color="#475569",
            font=("Segoe UI", 12)
        )
        self.entry_reg_confirm.grid(row=9, column=0, sticky="ew", pady=(0, 16))
        self.entry_reg_confirm.bind("<Return>", lambda event: self._handle_register())

        # Register Submit Button
        self.btn_reg_submit = ctk.CTkButton(
            self.form_frame,
            text="Create Investigator Account  ➔",
            height=48,
            corner_radius=12,
            fg_color=BLUE,
            hover_color=BLUE_HOVER,
            text_color="#FFFFFF",
            font=("Segoe UI", 14, "bold"),
            command=self._handle_register
        )
        self.btn_reg_submit.grid(row=10, column=0, sticky="ew", pady=(4, 8))

    # ---------------- Tab Switching ----------------
    def _switch_to_login(self):
        self.mode = "login"
        self.btn_tab_login.configure(fg_color=BLUE, text_color="#FFFFFF")
        self.btn_tab_register.configure(fg_color="transparent", text_color=MUTED)
        self.status_label.configure(text="")
        self._build_login_form()
        self._load_cached_email()

    def _switch_to_register(self):
        self.mode = "register"
        self.btn_tab_register.configure(fg_color=BLUE, text_color="#FFFFFF")
        self.btn_tab_login.configure(fg_color="transparent", text_color=MUTED)
        self.status_label.configure(text="")
        self._build_register_form()

    # ---------------- Password Visibility ----------------
    def _toggle_password_visibility(self):
        self.password_visible = not self.password_visible
        if self.password_visible:
            self.entry_password.configure(show="")
            self.btn_toggle_pwd.configure(text="🔒 Hide")
        else:
            self.entry_password.configure(show="*")
            self.btn_toggle_pwd.configure(text="👁 Show")

    def _toggle_reg_password_visibility(self):
        self.reg_password_visible = not self.reg_password_visible
        if self.reg_password_visible:
            self.entry_reg_password.configure(show="")
            self.entry_reg_confirm.configure(show="")
            self.btn_reg_toggle_pwd.configure(text="🔒 Hide")
        else:
            self.entry_reg_password.configure(show="*")
            self.entry_reg_confirm.configure(show="*")
            self.btn_reg_toggle_pwd.configure(text="👁 Show")

    # ---------------- Cache Management ----------------
    def _load_cached_email(self):
        try:
            if os.path.exists(CACHE_FILE):
                with open(CACHE_FILE, "r", encoding="utf-8") as f:
                    cached = json.load(f)
                    email = cached.get("email", "")
                    if email and hasattr(self, "entry_email"):
                        self.entry_email.delete(0, "end")
                        self.entry_email.insert(0, email)
        except Exception:
            pass

    def _save_cached_email(self, email):
        try:
            if self.remember_var.get():
                with open(CACHE_FILE, "w", encoding="utf-8") as f:
                    json.dump({"email": email}, f, indent=4)
            else:
                if os.path.exists(CACHE_FILE):
                    os.remove(CACHE_FILE)
        except Exception:
            pass

    # ---------------- Helpers ----------------
    def _set_status(self, text, color=RED):
        self.status_label.configure(text=text, text_color=color)

    # ---------------- Action Handlers ----------------
    def _handle_login(self):
        email = self.entry_email.get().strip()
        password = self.entry_password.get().strip()

        if not email:
            self._set_status("Please enter your investigator email address.")
            self.entry_email.focus_set()
            return
        if not EMAIL_REGEX.match(email):
            self._set_status("Invalid email format. E.g. investigator@forensic.ai")
            self.entry_email.focus_set()
            return
        if not password:
            self._set_status("Please enter your password.")
            self.entry_password.focus_set()
            return

        self.btn_submit.configure(state="disabled", text="Authenticating...")
        self._set_status("Verifying credentials with ForensicAgent security engine...", color=CYAN)

        def run_auth():
            result = login_investigator(email, password)

            def update_ui():
                self.btn_submit.configure(state="normal", text="Sign In to Forensic Workspace  ➔")
                if result.get("success"):
                    self._save_cached_email(email)
                    self._set_status("Authentication successful! Loading workspace...", color=GREEN)
                    user_data = result.get("user", {"name": "Investigator", "email": email, "role": "Analyst"})
                    if self.on_login_success:
                        self.after(300, lambda: self.on_login_success(user_data))
                else:
                    err = result.get("error", "Invalid credentials. Please try again.")
                    self._set_status(err, color=RED)

            self.post_ui(update_ui)

        threading.Thread(target=run_auth, daemon=True).start()

    def _handle_register(self):
        name = self.entry_reg_name.get().strip()
        email = self.entry_reg_email.get().strip()
        role = self.entry_reg_role.get().strip() or "Digital Forensics Analyst"
        password = self.entry_reg_password.get().strip()
        confirm = self.entry_reg_confirm.get().strip()

        if not name:
            self._set_status("Please enter your full name.")
            self.entry_reg_name.focus_set()
            return
        if not email:
            self._set_status("Please enter your email address.")
            self.entry_reg_email.focus_set()
            return
        if not EMAIL_REGEX.match(email):
            self._set_status("Please enter a valid email format.")
            self.entry_reg_email.focus_set()
            return
        if not password or len(password) < 6:
            self._set_status("Password must be at least 6 characters long.")
            self.entry_reg_password.focus_set()
            return
        if password != confirm:
            self._set_status("Passwords do not match. Please re-enter.")
            self.entry_reg_confirm.focus_set()
            return

        self.btn_reg_submit.configure(state="disabled", text="Creating Account...")
        self._set_status("Provisioning investigator credentials...", color=CYAN)

        def run_reg():
            result = register_investigator(name, email, password, role)

            def update_ui():
                self.btn_reg_submit.configure(state="normal", text="Create Investigator Account  ➔")
                if result.get("success"):
                    self._set_status("Account created! Please sign in with your credentials.", color=GREEN)
                    self.after(600, lambda: self._switch_to_login_with_creds(email, password))
                else:
                    err = result.get("error", "Registration failed.")
                    self._set_status(err, color=RED)

            self.post_ui(update_ui)

        threading.Thread(target=run_reg, daemon=True).start()

    def _switch_to_login_with_creds(self, email, password):
        self._switch_to_login()
        self.entry_email.delete(0, "end")
        self.entry_email.insert(0, email)
        self.entry_password.delete(0, "end")
        self.entry_password.insert(0, password)
        self._set_status("Account created successfully. Click Sign In to enter.", color=GREEN)
