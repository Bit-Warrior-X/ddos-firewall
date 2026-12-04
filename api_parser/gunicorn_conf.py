# gunicorn_conf.py
"""Gunicorn settings for Angelos: `gunicorn -c gunicorn_conf.py app:app`.

Exactly ONE worker process: the FIFO listener, report spool, sync threads and
in-process caches must exist once per host. Concurrency comes from gthread
threads inside that worker. Plain .py (not compiled by setup.py).
"""
import os
import sys
import threading

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

# Same stamped ANGELOS_LOG_FILE redirect as `python app.py`. Done in the master
# so gunicorn's own messages land there too; the worker inherits it.
from stamped_log import install_log_redirect  # noqa: E402

install_log_redirect()

# Not `import config`: gunicorn treats every top-level name in this file as a
# setting, and "config" is one (the config file path).
import config as _angelos_config  # noqa: E402

wsgi_app = "app:app"
bind = [f"{_angelos_config.SERVER_IP}:{_angelos_config.SERVER_PORT}"]
workers = 1  # never raise: background threads would run once per worker
worker_class = "gthread"
threads = int(os.environ.get("ANGELOS_THREADS", "16"))
preload_app = False  # import the app (and its Redis pools) only in the worker
max_requests = 0  # no periodic worker recycling (it would re-run startup sync)
keepalive = 5
# gthread heartbeats from its main loop, so long requests are not killed by
# this; it only bounds a stuck worker.
timeout = 120
graceful_timeout = 10
limit_request_line = 8190
proc_name = "angelos"
# gunicorn >= 24 opens a control socket under /run/user/<uid>; not used here.
# (Older releases ignore unknown names in this file.)
control_socket_disable = True
errorlog = "-"
# Werkzeug logged every request; keep that unless turned off with
# ANGELOS_ACCESS_LOG= (empty).
accesslog = os.environ.get("ANGELOS_ACCESS_LOG", "-") or None


def post_worker_init(worker):
    """Start background workers once, in the single worker, before serving.

    initialize_app can take a while (license check, L4 list sync); run it on a
    helper thread and keep heartbeating so the arbiter does not time us out.
    """
    from core.app_factory import initialize_app

    done = threading.Event()
    failure = []

    def _run():
        try:
            initialize_app(start_workers=True)
        except BaseException as exc:  # surfaced below; worker must not serve
            failure.append(exc)
        finally:
            done.set()

    threading.Thread(target=_run, name="angelos_init", daemon=True).start()
    while not done.wait(1.0):
        worker.notify()
    if failure:
        raise failure[0]


def worker_exit(server, worker):
    try:
        from core.app_factory import cleanup_on_exit
        cleanup_on_exit()
    except Exception:
        pass
