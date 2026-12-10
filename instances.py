"""Instance definitions for isolated official Claude Desktop accounts and fixed exits.

Loaded from the shared JSON config (egress_config.py). A missing or invalid config
leaves INSTANCES empty; every entry point then refuses to start instead of
guessing an exit.
"""
import egress_config
from egress_config import ConfigError, InstanceConfig  # noqa: F401  (re-exported)

try:
    CONFIG = egress_config.load()
    CONFIG_ERROR = None
except ConfigError as error:
    CONFIG = None
    CONFIG_ERROR = str(error)

INSTANCES = {inst.name: inst for inst in CONFIG.instances} if CONFIG else {}
# The first instance shares its dedicated proxy with the terminal CLI guard.
PRIMARY = CONFIG.primary if CONFIG else None
DEFAULT_NAME = PRIMARY.name if PRIMARY else None
FORBIDDEN_LOCAL_PORTS = CONFIG.forbidden_local_ports if CONFIG else frozenset()


def get_instance(name=None):
    if CONFIG is None:
        raise ValueError(CONFIG_ERROR)
    name = name or DEFAULT_NAME
    if name not in INSTANCES:
        raise ValueError(f'未知实例：{name}')
    return INSTANCES[name]


def peer_instances(name):
    return [cfg for key, cfg in INSTANCES.items() if key != name]


SECONDARY = CONFIG.instances[1] if CONFIG and len(CONFIG.instances) > 1 else None
