import os

from flask import Flask, g, jsonify, request
from flask_cors import CORS

from routes.evidence import evidence_bp
from routes.investigation import investigation_bp
from routes.nlp import nlp_bp
from routes.folder_investigation import folder_investigation_bp
from routes.deleted_files import deleted_files_bp
from routes.auth import auth_bp, resolve_session


def create_app():
    app = Flask(__name__)

    allowed_origins = [
        origin.strip()
        for origin in os.environ.get("FORENSICAGENT_ALLOWED_ORIGINS", "").split(",")
        if origin.strip()
    ]
    if "*" in allowed_origins:
        raise ValueError("FORENSICAGENT_ALLOWED_ORIGINS must not contain a wildcard origin.")
    if allowed_origins:
        CORS(app, resources={r"/api/*": {"origins": allowed_origins}})

    # Allow reasonably large evidence archives for folder investigations.
    app.config["MAX_CONTENT_LENGTH"] = 300 * 1024 * 1024

    @app.before_request
    def require_api_authentication():
        if (
            not request.path.startswith("/api/")
            or request.path == "/api/health"
            or request.path.startswith("/api/auth/")
            or request.method == "OPTIONS"
        ):
            return None

        authorization = request.headers.get("Authorization", "")
        scheme, separator, token = authorization.partition(" ")
        user = resolve_session(token.strip()) if separator and scheme.lower() == "bearer" else None
        if not user:
            return jsonify({
                "success": False,
                "error": "Authentication required. Sign in and provide a valid bearer token."
            }), 401
        g.current_user = user
        return None

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        response.headers.setdefault("Cache-Control", "no-store")
        if request.is_secure:
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        return response

    app.register_blueprint(auth_bp, url_prefix="/api/auth")
    app.register_blueprint(evidence_bp, url_prefix="/api/evidence")
    app.register_blueprint(investigation_bp, url_prefix="/api/investigation")
    app.register_blueprint(nlp_bp, url_prefix="/api/nlp")
    app.register_blueprint(folder_investigation_bp, url_prefix="/api/investigation")
    app.register_blueprint(deleted_files_bp, url_prefix="/api/deleted-files")

    @app.route("/")
    def home():
        return jsonify({
            "project": "ForensicAgent",
            "description": "AI Agent for Automated Digital Forensics Investigation",
            "status": "running"
        })

    @app.route("/api/health")
    def health():
        return jsonify({"status": "healthy"})

    return app


app = create_app()


if __name__ == "__main__":
    app.run(
    host="127.0.0.1",
    port=5000,
    debug=False,
    use_reloader=False
)
