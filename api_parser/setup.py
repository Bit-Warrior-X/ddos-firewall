# setup.py
"""Setup script for compiling Python modules to .so files."""
import os

from setuptools import setup, Extension
from Cython.Build import cythonize
from Cython.Distutils import build_ext

ROOT_DIR = os.path.abspath(os.path.dirname(__file__))
EBPF_DIR = os.path.join(ROOT_DIR, "..", "ebpf_firewall")

# List of modules to compile to .so
extensions = [
    Extension("core.database", ["core/database.py"]),
    Extension("core.api_client", ["core/api_client.py"]),
    Extension("core.report_spool", ["core/report_spool.py"]),
    Extension("core.l4_attack_archive", ["core/l4_attack_archive.py"]),
    Extension("core.log_retention", ["core/log_retention.py"]),
    Extension("core.firewall", ["core/firewall.py"]),
    Extension("core.redis_client", ["core/redis_client.py"]),
    Extension("core.listening_ports", ["core/listening_ports.py"]),
    Extension("core.fifo_worker", ["core/fifo_worker.py"]),
    Extension("core.temporary_blacklist_monitor", ["core/temporary_blacklist_monitor.py"]),
    Extension("core.license_check", ["core/license_check.py"]),
    Extension("core.license_monitor", ["core/license_monitor.py"]),
    Extension("core.license_token", ["core/license_token.py"]),
    Extension("core.component_licenses", ["core/component_licenses.py"]),
    Extension("routes.license_routes", ["routes/license_routes.py"]),
    Extension("core.edge_list_sync", ["core/edge_list_sync.py"]),
    Extension("core.athens_cache_stats", ["core/athens_cache_stats.py"]),
    Extension("core.cache_hit_sync", ["core/cache_hit_sync.py"]),
    Extension("core.l7_attack_sync", ["core/l7_attack_sync.py"]),
    Extension("core.l7_escalate", ["core/l7_escalate.py"]),
    Extension("core.metrics_sync", ["core/metrics_sync.py"]),
    Extension("core.backend_whitelist", ["core/backend_whitelist.py"]),
    Extension("core.shield_config", ["core/shield_config.py"]),
    Extension("core.shield_report_sync", ["core/shield_report_sync.py"]),
    Extension("core.feed_sync", ["core/feed_sync.py"]),
    Extension("core.initializer", ["core/initializer.py"]),
    Extension("core.app_factory", ["core/app_factory.py"]),
    Extension("utils.auth", ["utils/auth.py"]),
    Extension("utils.validators", ["utils/validators.py"]),
    Extension("routes.l4_routes", ["routes/l4_routes.py"]),
    Extension("routes.l7_routes", ["routes/l7_routes.py"]),
    Extension("routes.common_routes", ["routes/common_routes.py"]),
    Extension("routes.internal_routes", ["routes/internal_routes.py"]),
    Extension("routes.attack_routes", ["routes/attack_routes.py"]),
    Extension(
        "core._license_native",
        sources=[
            "native/license_python.c",
            os.path.join(EBPF_DIR, "userspace/src/ebpf_firewall_utils.c"),
            "native/license_log_stub.c",
        ],
        include_dirs=[
            os.path.join(EBPF_DIR, "userspace/include"),
            EBPF_DIR,
        ],
        # ebpf_firewall_utils.c reads BPF maps (bpf_map_lookup_elem/_batch),
        # so the module needs libbpf like Sparta; without it the import fails.
        libraries=["crypto", "bpf"],
        extra_compile_args=[
            "-include",
            os.path.join(EBPF_DIR, "common.h"),
            "-O2",
            "-fstack-protector-strong",
            "-D_FORTIFY_SOURCE=2",
        ],
        extra_link_args=["-Wl,-z,relro,-z,now"],
    ),
]

setup(
    name="api_parser",
    ext_modules=cythonize(
        extensions,
        compiler_directives={
            'language_level': "3",
            'embedsignature': False,
        },
        build_dir="build"
    ),
    cmdclass={'build_ext': build_ext},
    zip_safe=False,
)

