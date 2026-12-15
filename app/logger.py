"""Session logging and report path helpers."""

from __future__ import annotations

import logging
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from app.privacy import log_line, private_dir
from config.defaults import LOGS_ROOT
from reports import generate_security_report

if TYPE_CHECKING:
    from app.services.system.scope import SessionScope


class _PrivateLog(logging.FileHandler):
    def emit(self, record):
        try:
            super().emit(record)
        except OSError:
            # Opening a delayed file can fail before logging handles write errors.
            self.handleError(record)

    def handleError(self, record):
        # The standard logging fallback prints the original, unredacted arguments.
        if not getattr(self, "_warned", False):
            self._warned = True
            print(
                "WiFiAngel · Could not write a private log. Check disk space and permissions.",
                file=sys.stderr,
            )

    def _open(self):
        def opener(name, flags):
            return os.open(name, flags | os.O_NOFOLLOW, 0o600)

        return open(self.baseFilename, "a", encoding="utf-8", opener=opener)


class _Fields(logging.Formatter):
    def __init__(self, *fields):
        super().__init__()
        self.fields = fields

    def format(self, record):
        values = (
            record.getMessage() if field == "message" else getattr(record, field, "") for field in self.fields
        )
        return "\t".join([self.formatTime(record), *(log_line(v) for v in values)])


class Logger:
    def __init__(self, *, logs_root: Path | None = None) -> None:
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid4().hex[:8]
        self.log_dir = private_dir(Path(logs_root) if logs_root else LOGS_ROOT) / self.timestamp
        self.log_dir.mkdir(mode=0o700)
        self.scope: SessionScope | None = None
        self.results: list[dict[str, str]] = []
        self.rogue_findings: tuple = ()
        self.target_notes: tuple = ()
        self._streams = []
        self.logger = self._stream("main", "levelname", "message")
        self.attack_logger = self._stream("attacks", "attack_type", "message")
        self.network_logger = self._stream("networks", "network", "message")
        self.client_logger = self._stream("clients", "client", "message")
        self.evil_twin_logger = self._stream("evil_twin", "evil_twin", "message")
        self.dns_logger = self._stream("dns_queries", "client_ip", "query", "type")
        self.traffic_logger = self._stream("traffic", "src", "dst", "bytes", "protocol")

    def _stream(self, name, *fields):
        path = self.log_dir / f"{name}.log"
        setattr(
            self,
            {"attacks": "attack", "networks": "network", "clients": "client", "dns_queries": "dns"}.get(
                name, name
            )
            + "_log",
            path,
        )
        logger = logging.Logger(f"WiFiAngel.{self.timestamp}.{name}", logging.INFO)
        logger.propagate = False
        handler = _PrivateLog(path, encoding="utf-8", delay=True)
        handler.setFormatter(_Fields(*fields))
        logger.addHandler(handler)
        self._streams.append(logger)
        return logger

    def close(self):
        failure = None
        for logger in self._streams:
            for handler in logger.handlers[:]:
                logger.removeHandler(handler)
                try:
                    handler.close()
                except OSError as exc:
                    failure = exc
        if failure:
            raise failure

    def log_attack(self, attack_type: str, message: str, **kwargs):
        extra = {"attack_type": attack_type}
        extra.update(kwargs)
        self.attack_logger.info(message, extra=extra)

    def log_network(self, network_ssid: str, message: str, **kwargs):
        extra = {"network": network_ssid}
        extra.update(kwargs)
        self.network_logger.info(message, extra=extra)

    def log_client(self, client_mac: str, message: str, **kwargs):
        extra = {"client": client_mac}
        extra.update(kwargs)
        self.client_logger.info(message, extra=extra)

    def log_evil_twin(self, message: str, **kwargs):
        is_error = bool(kwargs.pop("error", False))
        extra = {"evil_twin": kwargs.get("ssid", "Unknown")}
        extra.update(kwargs)
        if is_error:
            self.evil_twin_logger.error(message, extra=extra)
            self.error(f"Evil Twin: {message}")
        else:
            self.evil_twin_logger.info(message, extra=extra)

    def log_dns_query(self, client_ip: str, query: str, query_type: str):
        extra = {
            "client_ip": client_ip,
            "query": query,
            "type": query_type,
        }
        self.dns_logger.info(f"DNS Query: {query}", extra=extra)

    def log_traffic(self, src: str, dst: str, bytes_count: str, protocol: str):
        extra = {
            "src": src,
            "dst": dst,
            "bytes": bytes_count,
            "protocol": protocol,
        }
        self.traffic_logger.info(f"Traffic: {src} -> {dst}", extra=extra)

    def info(self, msg: object, *args: object, **kwargs: Any) -> None:
        self.logger.info(msg, *args, **kwargs)

    def warning(self, msg: object, *args: object, **kwargs: Any) -> None:
        self.logger.warning(msg, *args, **kwargs)

    def error(self, msg: object, *args: object, **kwargs: Any) -> None:
        self.logger.error(msg, *args, **kwargs)

    def debug(self, msg: object, *args: object, **kwargs: Any) -> None:
        self.logger.debug(msg, *args, **kwargs)

    def set_scope(self, scope: SessionScope) -> None:
        """Store the authorized-test scope next to the session logs."""
        from app.services.system.scope import scope_path, write_scope

        self.scope = scope
        write_scope(scope_path(self.log_dir), scope)

    def record_result(self, module: str, target: str, status: str, detail: str = "") -> None:
        """Keep a bounded in-memory list of assessment outcomes for the report."""
        self.results.append(
            {"module": str(module), "target": str(target), "status": str(status), "detail": str(detail)}
        )
        del self.results[:-200]

    def generate_report(
        self,
        networks: dict | None = None,
        lab_sessions: list | None = None,
        *,
        masked: bool = True,
        language: str | None = None,
    ) -> Path:
        from wifi.artifacts import evidence_path_for
        from wifi.evidence import read_manifest

        evidence_file = evidence_path_for(self.log_dir)
        evidence = read_manifest(evidence_file) if evidence_file.exists() else None
        return generate_security_report(
            self.log_dir,
            self.timestamp,
            networks=networks,
            lab_sessions=lab_sessions,
            masked=masked,
            scope=self.scope,
            evidence=evidence,
            results=self.results,
            rogue_findings=self.rogue_findings or None,
            notes=self.target_notes or None,
            language=language,
        )
