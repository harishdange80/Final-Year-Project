"""
Securitry application factory.
Usage: from app import create_app; app = create_app()
"""

import os
import logging
from flask import Flask

from .config import get_config, INSTANCE_DIR, LOGS_DIR
from .extensions import limiter, login_manager, csrf, mail
from .utils.storage import init_db
from .utils.logger import setup_logging

log = logging.getLogger(__name__)


def create_app() -> Flask:
    """
    Application factory pattern.
    Creates and configures the Flask app, registers blueprints,
    and initialises all extensions.
    """
    # Ensure required directories exist before anything else
    os.makedirs(INSTANCE_DIR, exist_ok=True)
    os.makedirs(LOGS_DIR, exist_ok=True)

    app = Flask(__name__, instance_relative_config=True)

    # Copy generated planet assets to static directory
    import shutil
    static_images_dir = os.path.join(app.root_path, "static", "images")
    os.makedirs(static_images_dir, exist_ok=True)
    
    src_dest_pairs = [
        (r"C:\Users\sahil\.gemini\antigravity-ide\brain\180bbcba-c808-4a8e-9537-09e9c3afaca1\earth_planet_1783884468062.png", os.path.join(static_images_dir, "earth_planet.png")),
        (r"C:\Users\sahil\.gemini\antigravity-ide\brain\180bbcba-c808-4a8e-9537-09e9c3afaca1\saturn_planet_1783884484351.png", os.path.join(static_images_dir, "saturn_planet.png")),
        (r"C:\Users\sahil\.gemini\antigravity-ide\brain\180bbcba-c808-4a8e-9537-09e9c3afaca1\mars_planet_1783884499774.png", os.path.join(static_images_dir, "mars_planet.png"))
    ]
    for src, dst in src_dest_pairs:
        if os.path.exists(src):
            try:
                shutil.copy2(src, dst)
            except Exception:
                pass

    # Restore interactive galaxy directory if the copied static file exists
    galaxy_src_dir = r"d:\Gemini Project\Final Year Project\Interactive Galaxy"
    galaxy_dst_file = os.path.join(app.root_path, "static", "js", "interactive_galaxy.js")
    if os.path.exists(galaxy_dst_file):
        try:
            os.makedirs(galaxy_src_dir, exist_ok=True)
            shutil.copy2(galaxy_dst_file, os.path.join(galaxy_src_dir, "script.js"))
            with open(os.path.join(galaxy_src_dir, "index.html"), "w") as f:
                f.write('<!DOCTYPE html>\n<html lang="en">\n\n  <head>\n    <meta charset="UTF-8">\n    <title>galaxy</title>\n    <link rel="stylesheet" \n    href="./style.css">\n\n  </head>\n    \n  <body>\n  <div class="experience">\n\n  </div>\n    <script  src="./script.js">\n      \n    </script>\n\n  </body>\n  \n</html>\n')
            with open(os.path.join(galaxy_src_dir, "style.css"), "w") as f:
                f.write('*\n{\n    margin: 0;\n    padding: 0;\n    box-sizing: border-box;\n}\n\nhtml,\nbody\n{\n    overflow: hidden;\n}\n\n.experience\n{\n    position: fixed;\n    width: 100vw;\n    height: 100vh;\n}\n\n.credits\n{\n    position: absolute;\n    bottom: 20px;\n    right: 20px;\n    color: #ffffff;\n    text-align: right;\n    font-family: \'Roboto\', sans-serif;\n}\n\n.credits a\n{\n    color: inherit;\n}\n')
            os.remove(galaxy_dst_file)
        except Exception as e:
            pass
    app.config.from_object(get_config())

    # ── Logging ──────────────────────────────────────────────────────────
    setup_logging(app)

    # ── Extensions ───────────────────────────────────────────────────────
    limiter.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)
    if mail is not None:
        mail.init_app(app)

    # Register the user loader for Flask-Login
    from .models import User

    @login_manager.user_loader
    def load_user(user_id: str):
        return User.load(int(user_id))

    # ── Database ──────────────────────────────────────────────────────────
    init_db(app.config["DB_PATH"])

    # ── Blueprints ────────────────────────────────────────────────────────
    from .blueprints.auth import bp as auth_bp
    from .blueprints.main import bp as main_bp
    from .blueprints.api import bp as api_bp
    from .blueprints.soc import bp as soc_bp
    from .blueprints.settings import bp as settings_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(main_bp)
    app.register_blueprint(api_bp)
    app.register_blueprint(soc_bp)
    app.register_blueprint(settings_bp)

    # ── APScheduler (scheduled auto-scans) ───────────────────────────────
    from .utils.scheduler import init_scheduler
    init_scheduler(app)

    # ── Security headers on every response ───────────────────────────────
    @app.after_request
    def set_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=()"
        return response

    log.info("Securitry app created (env=%s)", os.environ.get("FLASK_ENV", "development"))
    return app
