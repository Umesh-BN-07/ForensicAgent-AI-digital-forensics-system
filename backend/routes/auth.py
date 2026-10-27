import os
import json
import re
import secrets
from flask import Blueprint, request, jsonify
from werkzeug.security import generate_password_hash, check_password_hash

auth_bp = Blueprint("auth", __name__)

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
USERS_FILE = os.path.join(DATA_DIR, "users.json")

EMAIL_REGEX = re.compile(r"^[\w\.-]+@[\w\.-]+\.\w+$")


def _ensure_user_store():
    """Ensure data directory and users.json exist with a default investigator."""
    os.makedirs(DATA_DIR, exist_ok=True)
    if not os.path.exists(USERS_FILE):
        default_users = {
            "investigator@forensic.ai": {
                "name": "Lead Forensic Investigator",
                "email": "investigator@forensic.ai",
                "role": "Senior Forensic Analyst",
                "password_hash": generate_password_hash("Admin@123"),
                "created_at": "2026-01-01T00:00:00Z"
            }
        }
        with open(USERS_FILE, "w", encoding="utf-8") as f:
            json.dump(default_users, f, indent=4)


def _load_users():
    _ensure_user_store()
    try:
        with open(USERS_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _save_users(users):
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(USERS_FILE, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=4)


@auth_bp.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", "")).strip()

    if not email:
        return jsonify({"success": False, "error": "Email is required"}), 400
    if not password:
        return jsonify({"success": False, "error": "Password is required"}), 400

    users = _load_users()
    user = users.get(email)

    if not user or not check_password_hash(user.get("password_hash", ""), password):
        return jsonify({"success": False, "error": "Invalid email or password"}), 401

    session_token = secrets.token_hex(24)
    return jsonify({
        "success": True,
        "message": "Login successful",
        "token": session_token,
        "user": {
            "name": user.get("name", "Investigator"),
            "email": user.get("email", email),
            "role": user.get("role", "Forensic Analyst")
        }
    }), 200


@auth_bp.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip() or "Forensic Investigator"
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", "")).strip()
    role = str(data.get("role", "")).strip() or "Digital Forensics Analyst"

    if not email:
        return jsonify({"success": False, "error": "Email is required"}), 400
    if not EMAIL_REGEX.match(email):
        return jsonify({"success": False, "error": "Please provide a valid email address"}), 400
    if not password or len(password) < 6:
        return jsonify({"success": False, "error": "Password must be at least 6 characters long"}), 400

    users = _load_users()
    if email in users:
        return jsonify({"success": False, "error": "An investigator account with this email already exists"}), 409

    users[email] = {
        "name": name,
        "email": email,
        "role": role,
        "password_hash": generate_password_hash(password),
        "created_at": "2026-10-19T00:00:00Z"
    }
    _save_users(users)

    session_token = secrets.token_hex(24)
    return jsonify({
        "success": True,
        "message": "Account created successfully",
        "token": session_token,
        "user": {
            "name": name,
            "email": email,
            "role": role
        }
    }), 201


@auth_bp.route("/verify", methods=["GET"])
def verify():
    return jsonify({
        "status": "online",
        "service": "ForensicAgent Authentication Service",
        "version": "1.0.0"
    }), 200
