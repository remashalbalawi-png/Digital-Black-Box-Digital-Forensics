DEVICE_COLLECTOR_TYPES = frozenset({"WINDOWS", "LINUX"})
MANUAL_CONNECTOR_TYPES = frozenset({"SYSLOG", "API", "CUSTOM"})
ALL_COLLECTOR_TYPES = DEVICE_COLLECTOR_TYPES | MANUAL_CONNECTOR_TYPES

DEVICE_SOURCE_TYPES = frozenset({"WINDOWS", "LINUX"})
EXTERNAL_SOURCE_TYPES = frozenset({
    "FIREWALL",
    "DATABASE",
    "APPLICATION",
    "AUTHENTICATION",
    "NETWORK",
    "CLOUD",
    "OTHER",
})
ALL_SOURCE_TYPES = DEVICE_SOURCE_TYPES | EXTERNAL_SOURCE_TYPES


def is_device_collector(value: str | None) -> bool:
    return bool(value and value in DEVICE_COLLECTOR_TYPES)


def is_manual_connector(value: str | None) -> bool:
    return bool(value and value in MANUAL_CONNECTOR_TYPES)


def is_device_source(value: str | None) -> bool:
    return bool(value and value in DEVICE_SOURCE_TYPES)


def is_external_source(value: str | None) -> bool:
    return bool(value and value in EXTERNAL_SOURCE_TYPES)
