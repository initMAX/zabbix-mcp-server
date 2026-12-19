#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""An OpenTelemetry collector small enough for a test: it takes OTLP over
HTTP, HTTPS or gRPC (plain or TLS) on 127.0.0.1 and keeps what arrived.

Needs the packages of the ``otel`` extra; ``AVAILABLE`` says whether they are
there. ``mode`` changes what it does while it runs: "ok", or "refuse"
(answers every export with an error).
"""

from __future__ import annotations

import gzip
import os
import ssl
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

os.environ.setdefault("GRPC_VERBOSITY", "NONE")      # its core writes to stderr by itself
try:
    import grpc
    import opentelemetry.exporter.otlp.proto.http.trace_exporter  # noqa: F401
    import opentelemetry.sdk.trace  # noqa: F401
    import opentelemetry.sdk.logs  # noqa: F401
    from opentelemetry.proto.collector.logs.v1 import logs_service_pb2, logs_service_pb2_grpc
    from opentelemetry.proto.collector.metrics.v1 import metrics_service_pb2, metrics_service_pb2_grpc
    from opentelemetry.proto.collector.trace.v1 import trace_service_pb2, trace_service_pb2_grpc
    AVAILABLE = True
except ImportError:
    AVAILABLE = False


def make_certificate(directory: Path) -> tuple[Path, Path, Path]:
    """(CA, certificate, key): a private CA and a certificate for 127.0.0.1 signed by it.

    ``client.pem`` / ``client.key`` next to them is a client certificate of the same CA.
    """
    def openssl(*args: str) -> None:
        subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=directory)
    (directory / "ext.cnf").write_text("subjectAltName=IP:127.0.0.1,DNS:localhost\n"
                                       "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
    (directory / "ca.cnf").write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=Test CA\n"
        "[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n")
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-config", "ca.cnf",
            "-keyout", "ca.key", "-out", "ca.pem")
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=127.0.0.1", "-keyout", "srv.key", "-out", "srv.csr")
    openssl("x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-set_serial", "1",
            "-days", "2", "-extfile", "ext.cnf", "-out", "srv.pem")
    (directory / "client.cnf").write_text("basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n")
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=zabbix-mcp", "-keyout", "client.key",
            "-out", "client.csr")
    openssl("x509", "-req", "-in", "client.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-set_serial", "2",
            "-days", "2", "-extfile", "client.cnf", "-out", "client.pem")
    return directory / "ca.pem", directory / "srv.pem", directory / "srv.key"


def _value(value) -> object:
    return getattr(value, value.WhichOneof("value")) if value.WhichOneof("value") else None


def _attributes(pairs) -> dict:
    return {pair.key: _value(pair.value) for pair in pairs}


class Receiver:
    def __init__(self, protocol: str = "http", certificate: tuple[Path, Path] | None = None,
                 client_ca: Path | None = None) -> None:
        """With *client_ca* only a client that shows a certificate of that CA gets in."""
        self.mode = "ok"
        self._client_ca = client_ca
        self.lock = threading.Lock()
        #: the raw ExportTraceServiceRequest / ExportMetricsServiceRequest messages
        self.trace_requests: list = []
        self.metric_requests: list = []
        self.log_requests: list = []
        #: headers (gRPC: metadata) of every request, names in lower case
        self.headers: list[dict[str, str]] = []
        self.paths: list[str] = []
        if protocol == "grpc":
            self._start_grpc(certificate)
        else:
            self._start_http(certificate)
        self.url = f"{'https' if certificate else 'http'}://127.0.0.1:{self.port}"
        #: [telemetry].protocol for it, as written in the file
        self.option = '"' + (protocol + ('+tls' if certificate else '') if protocol == 'grpc' else (
            'https' if certificate else 'http')) + '"'

    def _take(self, kind: str, message, headers: dict[str, str]) -> None:
        with self.lock:
            self.headers.append(headers)
            {"traces": self.trace_requests, "metrics": self.metric_requests,
             "logs": self.log_requests}[kind].append(message)

    # -- transports --------------------------------------------------------

    def _start_http(self, certificate) -> None:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):  # noqa: N802
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                if self.headers.get("Content-Encoding") == "gzip":
                    body = gzip.decompress(body)
                outer.paths.append(self.path)
                status, answer = 200, b""
                if outer.mode == "refuse":
                    status = 400
                elif self.path == "/v1/traces":
                    message = trace_service_pb2.ExportTraceServiceRequest.FromString(body)
                    outer._take("traces", message, {k.lower(): v for k, v in self.headers.items()})
                elif self.path == "/v1/metrics":
                    message = metrics_service_pb2.ExportMetricsServiceRequest.FromString(body)
                    outer._take("metrics", message, {k.lower(): v for k, v in self.headers.items()})
                elif self.path == "/v1/logs":
                    message = logs_service_pb2.ExportLogsServiceRequest.FromString(body)
                    outer._take("logs", message, {k.lower(): v for k, v in self.headers.items()})
                else:
                    status = 404
                self.send_response(status)
                self.send_header("Content-Type", "application/x-protobuf")
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.daemon_threads = True
        server.handle_error = lambda *args: None        # a refused TLS handshake is part of a test
        if certificate:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*certificate)
            if self._client_ca:
                context.verify_mode = ssl.CERT_REQUIRED
                context.load_verify_locations(self._client_ca)
            server.socket = context.wrap_socket(server.socket, server_side=True)
        self.port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()

        def stop() -> None:
            server.shutdown()
            server.server_close()
        self.stop = stop

    def _start_grpc(self, certificate) -> None:
        outer = self

        def take(kind, request, context, answer):
            if outer.mode == "refuse":
                context.abort(grpc.StatusCode.PERMISSION_DENIED, "not for you")
            outer._take(kind, request, {k: v for k, v in context.invocation_metadata()})
            return answer

        class Traces(trace_service_pb2_grpc.TraceServiceServicer):
            def Export(self, request, context):  # noqa: N802
                return take("traces", request, context, trace_service_pb2.ExportTraceServiceResponse())

        class Metrics(metrics_service_pb2_grpc.MetricsServiceServicer):
            def Export(self, request, context):  # noqa: N802
                return take("metrics", request, context, metrics_service_pb2.ExportMetricsServiceResponse())

        class Logs(logs_service_pb2_grpc.LogsServiceServicer):
            def Export(self, request, context):  # noqa: N802
                return take("logs", request, context, logs_service_pb2.ExportLogsServiceResponse())

        server = grpc.server(ThreadPoolExecutor(max_workers=4))
        trace_service_pb2_grpc.add_TraceServiceServicer_to_server(Traces(), server)
        metrics_service_pb2_grpc.add_MetricsServiceServicer_to_server(Metrics(), server)
        logs_service_pb2_grpc.add_LogsServiceServicer_to_server(Logs(), server)
        if certificate:
            cert, key = (path.read_bytes() for path in certificate)
            self.port = server.add_secure_port("127.0.0.1:0", grpc.ssl_server_credentials(
                [(key, cert)], self._client_ca.read_bytes() if self._client_ca else None, bool(self._client_ca)))
        else:
            self.port = server.add_insecure_port("127.0.0.1:0")
        server.start()
        self.stop = lambda: server.stop(0).wait(5)

    # -- what arrived ------------------------------------------------------

    def raw(self) -> bytes:
        """Every byte that arrived, for "this is nowhere in it"."""
        with self.lock:
            return b"".join(m.SerializeToString() for m in self.trace_requests + self.metric_requests + self.log_requests)

    def spans(self) -> list[dict]:
        out = []
        with self.lock:
            for request in self.trace_requests:
                for resource in request.resource_spans:
                    for scope in resource.scope_spans:
                        for s in scope.spans:
                            out.append({
                                "name": s.name, "trace": s.trace_id.hex(), "id": s.span_id.hex(),
                                "parent": s.parent_span_id.hex(), "kind": s.kind, "scope": scope.scope.name,
                                "seconds": (s.end_time_unix_nano - s.start_time_unix_nano) / 1e9,
                                "status": s.status.code, "message": s.status.message, "events": len(s.events),
                                "state": s.trace_state, "attributes": _attributes(s.attributes),
                                "resource": _attributes(resource.resource.attributes)})
        return out

    def logs(self) -> list[dict]:
        out = []
        with self.lock:
            for request in self.log_requests:
                for resource in request.resource_logs:
                    for scope in resource.scope_logs:
                        for r in scope.log_records:
                            out.append({
                                "body": _value(r.body), "severity": r.severity_text, "number": r.severity_number,
                                "logger": scope.scope.name, "trace": r.trace_id.hex() if any(r.trace_id) else "", "span": r.span_id.hex() if any(r.span_id) else "",
                                "time": r.time_unix_nano / 1e9, "attributes": _attributes(r.attributes),
                                "resource": _attributes(resource.resource.attributes)})
        return out

    def metric_types(self) -> dict[str, tuple]:
        """name -> (kind of the points, unit, monotonic, temporality) as the last export says it."""
        out = {}
        with self.lock:
            for resource in self.metric_requests[-1].resource_metrics:
                for scope in resource.scope_metrics:
                    for metric in scope.metrics:
                        kind = metric.WhichOneof("data")
                        data = getattr(metric, kind)
                        out[metric.name] = (kind, metric.unit, getattr(data, "is_monotonic", None),
                                            getattr(data, "aggregation_temporality", None))
        return out

    def metrics(self) -> dict[tuple, float]:
        """The last export: series -> value (a histogram: its count), like test_metrics.parse."""
        with self.lock:
            if not self.metric_requests:
                return {}
            request = self.metric_requests[-1]
        out: dict[tuple, float] = {}
        for resource in request.resource_metrics:
            for scope in resource.scope_metrics:
                for metric in scope.metrics:
                    for point in getattr(metric, metric.WhichOneof("data")).data_points:
                        key = (metric.name, *_attributes(point.attributes).items())
                        if metric.WhichOneof("data") == "histogram":
                            out[key] = point.count
                        else:
                            out[key] = getattr(point, point.WhichOneof("value"))
        return out

    def wait(self, predicate, timeout: float = 20):
        """What *predicate(self)* returns once that is true."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            found = predicate(self)
            if found:
                return found
            time.sleep(0.05)
        raise AssertionError(f"did not arrive; spans: {[s['name'] for s in self.spans()]}, "
                             f"metric exports: {len(self.metric_requests)}, paths: {set(self.paths)}")
