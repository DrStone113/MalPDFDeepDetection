"""Production CLI, Folder Guard, and OASIS SARIF 2.1.0 reporting package."""

from __future__ import annotations

from malpdf.guard_cli.runner import (
    EXIT_OK,
    EXIT_THREAT_DETECTED,
    EXIT_UNAVAILABLE_OR_LOCKED,
    EXIT_USAGE_OR_IO_ERROR,
    build_parser,
    dispatch_guard_command,
    load_scanner_engine,
    main,
    register_guard_subcommands,
)
from malpdf.guard_cli.sarif import (
    SARIF_SCHEMA_URI,
    SARIF_VERSION,
    build_sarif_report,
    build_sarif_rules,
    write_sarif_report,
)

__all__ = [
    "EXIT_OK",
    "EXIT_THREAT_DETECTED",
    "EXIT_UNAVAILABLE_OR_LOCKED",
    "EXIT_USAGE_OR_IO_ERROR",
    "SARIF_SCHEMA_URI",
    "SARIF_VERSION",
    "build_parser",
    "build_sarif_report",
    "build_sarif_rules",
    "dispatch_guard_command",
    "load_scanner_engine",
    "main",
    "register_guard_subcommands",
    "write_sarif_report",
]
