"""
Exultia Kinetic Standalone Engine
Autonomous zero-downtime hotfix stream and sub-second deterministic rollback engine.
"""

__version__ = "2.5.18"
__author__ = "Exultia Security Technologies"

try:
    from .runtime_env import configure_tls_ca_bundle

    configure_tls_ca_bundle()
except Exception:
    pass
