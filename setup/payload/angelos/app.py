# app.py
"""Main Flask application entry point - minimal wrapper for compiled app factory.

Production: gunicorn -c gunicorn_conf.py app:app (one gthread worker; the hook
there starts the background workers). `python app.py` still works as a fallback
with the Werkzeug server.
"""
import os
import sys

# Plain module next to app.py; gunicorn_conf.py uses it too (master process).
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
from stamped_log import install_log_redirect

_log_file = install_log_redirect()

import logging
from core.app_factory import create_app, initialize_app, cleanup_on_exit
import config

# Create the Flask app (logic is in compiled .so file)
app = create_app()
if not app.logger.handlers:
    logging.basicConfig(level=logging.INFO,
                        format="%(levelname)s %(message)s" if _log_file
                        else "%(asctime)s %(levelname)s %(message)s")
app.logger.setLevel(logging.INFO)
        
if __name__ == '__main__':
    # No debugger (remote code execution on error pages) and no reloader (it
    # restarts the agent - wiping and re-syncing L4 lists - whenever a module
    # file changes on disk).
    initialize_app(start_workers=True)
    app.run(host=config.SERVER_IP, port=config.SERVER_PORT, debug=False,
            use_reloader=False, threaded=True)
    print("\n[API_PARSER] Shutting down...")
    cleanup_on_exit()
