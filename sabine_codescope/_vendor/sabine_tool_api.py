"""
Sabine Tool API — Shared contracts for external tool plugins.
================================================================
Zero dependencies. Used by Sabine Core and all tool plugins.
Signed: SmokerGreenOG
"""

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Mapping, Protocol, Sequence, runtime_checkable


# ─── Data Models ──────────────────────────────────

class InstallationMode(str, Enum):
    MANAGED_BINARY = "managed_binary"
    MANAGED_JAR = "managed_jar" 
    MANAGED_PYTHON_ENV = "managed_python_env"
    EXTERNAL_SERVICE = "external_service"
    MANUAL_ONLY = "manual_only"


class InstallChoice(str, Enum):
    AUTOMATIC = "automatic"
    SELECT_EXISTING = "select_existing"
    MANUAL = "manual"
    CANCEL = "cancel"


@dataclass(frozen=True, slots=True)
class ExternalDependency:
    dependency_id: str
    display_name: str
    executable_names: tuple[str, ...]
    environment_variables: tuple[str, ...] = ()
    supported_versions: str = "*"
    installation_mode: InstallationMode = InstallationMode.MANUAL_ONLY
    official_sources: tuple[str, ...] = ()
    requires_admin: bool = False
    min_version: str | None = None
    max_version: str | None = None


@dataclass(frozen=True, slots=True)
class ToolMetadata:
    tool_id: str
    display_name: str
    plugin_version: str
    operations: tuple[str, ...]
    supported_platforms: tuple[str, ...] = ("windows", "linux", "macos")
    requires_network: bool = False
    executes_external_code: bool = True
    dependencies: tuple[ExternalDependency, ...] = ()


@dataclass(slots=True)
class ToolStatus:
    dependency_id: str = ""
    available: bool = False
    path: Path | None = None
    version: str | None = None
    supported: bool = False
    managed_by_sabine: bool = False
    verified: bool = False
    reason: str | None = None


@dataclass(slots=True)
class ToolRequest:
    operation: str
    project_path: Path | None = None
    arguments: Mapping[str, Any] = field(default_factory=dict)
    request_id: str = ""


@dataclass(slots=True)
class ToolResult:
    success: bool
    tool_id: str = ""
    operation: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    error_code: str | None = None
    error_message: str | None = None
    stdout: str | None = None
    stderr: str | None = None
    return_code: int | None = None
    duration_ms: int | None = None
    resolved_paths: dict[str, str] = field(default_factory=dict)
    dependency_version: str | None = None
    managed_install: bool = False

    @classmethod
    def requires_dependency(cls, tool_id: str, dependency_id: str) -> "ToolResult":
        return cls(
            success=False,
            tool_id=tool_id,
            error_code="DEPENDENCY_REQUIRED",
            error_message=f"Dependency '{dependency_id}' is required but not installed.",
            data={"dependency_id": dependency_id},
        )


# ─── Plugin Protocol ──────────────────────────────

@runtime_checkable
class SabineToolPlugin(Protocol):
    metadata: ToolMetadata

    def probe(self) -> ToolStatus: ...
    def execute(self, request: ToolRequest) -> ToolResult: ...
    def cancel(self, request_id: str) -> bool: ...
    def cleanup(self) -> None: ...


# ─── Errors ───────────────────────────────────────

class SabineToolError(RuntimeError):
    error_code = "TOOL_ERROR"


class ToolUnavailableError(SabineToolError):
    error_code = "TOOL_UNAVAILABLE"


class ToolPermissionRequired(SabineToolError):
    error_code = "INSTALL_PERMISSION_REQUIRED"


class ToolIntegrityError(SabineToolError):
    error_code = "TOOL_INTEGRITY_ERROR"


class ToolInstallationError(SabineToolError):
    error_code = "TOOL_INSTALLATION_ERROR"


class ToolExecutionError(SabineToolError):
    error_code = "TOOL_EXECUTION_ERROR"


class ToolTimeoutError(SabineToolError):
    error_code = "TOOL_TIMEOUT"
