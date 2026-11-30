"""Shared surface the handler mixins rely on, declared as a ``Protocol``.

Each handler mixin references attributes and helpers that live on the concrete
:class:`~dcpstudio.testrunner.runner.TestRunner` (or on a sibling mixin). mypy
cannot see those through the mixin pattern, so this module declares the surface
once as a :class:`typing.Protocol` and every mixin inherits it. The protocol is
structural: ``TestRunner`` satisfies it without any runtime base class, so the
``getattr(self, f"_test_{id}")`` dispatch and the mixin composition are
unchanged.
"""

from __future__ import annotations

from datetime import datetime
from typing import Protocol

from ...config import AppConfig
from ...model import DeviceIdentity, DiscoveryResult, TestResult
from ...operations import OperationSpec
from ...outcomes import TestStatus
from ...services.discovery import DiscoveryService
from ...services.get import GetService
from ...services.write import (
    WriteAuthorization,
    WriteConfig,
    WriteRequest,
    WriteResult,
    WriteService,
)
from ...transport.base import DcpTransport
from ..cases import TestCase


class HandlerSurface(Protocol):
    """Attributes and helpers shared by the functional-test handler mixins."""

    transport: DcpTransport
    config: AppConfig
    target: DeviceIdentity | None
    latest_discovery: DiscoveryResult | None
    write_authorizations: dict[str, WriteAuthorization]
    write_parameters: dict[str, dict]

    def _result(
        self,
        case: TestCase,
        status: TestStatus,
        detail: str,
        *,
        started: datetime | None = None,
        evidence: dict | None = None,
        warnings: list[str] | None = None,
    ) -> TestResult: ...

    def _discovery(self) -> DiscoveryService: ...

    def _getter(self) -> GetService: ...

    def _writer(self) -> WriteService: ...

    def _ensure_capture(self) -> tuple[bool, str]: ...

    def _ensure_services(self) -> tuple[DiscoveryService, GetService, WriteService]: ...

    def _write_config(self) -> WriteConfig: ...

    def _prepare_guarded_write(
        self,
        case: TestCase,
        *,
        kind: str,
        params: dict,
        spec: OperationSpec,
    ) -> tuple[WriteRequest | None, str]: ...

    def _refresh_declared_target(self) -> None: ...

    def _write_outcome(
        self,
        case: TestCase,
        result: WriteResult,
        *,
        reset: bool = False,
    ) -> TestResult: ...