"""Every User-Agent field line reaches the engine, combined (LEDGER 6.1247).

Django reads ``request.META``, so what the engine sees is what the server hands over:
under WSGI the environ, under ASGI the scope turned into META by ``ASGIRequest``.
Both join repeated lines with "," (one octet). Django's test ``Client`` takes headers
as a dict and cannot send two User-Agent lines, so the WSGI cases run through
gunicorn on loopback driven by a raw-socket client, and the ASGI cases hand
``ASGIHandler`` the scope an ASGI server builds, with one ``user-agent`` entry per
line. The 512-octet boundary counts the one-octet separator.
"""

import asyncio
import json
import os
import socket
import subprocess
import sys
import time
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import NamedTuple
from unittest import mock

import pytest
from django.conf import settings
from django.core.handlers.asgi import ASGIHandler
from django.core.handlers.wsgi import WSGIHandler
from django.core.wsgi import get_wsgi_application
from django.http import HttpRequest, HttpResponse
from django.test import override_settings
from django.urls import path
from guard_core.models import SecurityConfig
from guard_core.protocols.response_protocol import GuardResponse
from guard_core.sync.core.checks.implementations.user_agent import UserAgentCheck
from guard_core.sync.protocols.request_protocol import SyncGuardRequest

SINK_ENV = "GUARD_UA_LINES_SINK"
BLOCKED = "evilbot"
OVER_LENGTH_OCTETS = 512
SEPARATOR = ","
ROOT = Path(__file__).resolve().parent.parent


def index(request: HttpRequest) -> HttpResponse:
    return HttpResponse("ok")


urlpatterns = [path("", index)]


def _config() -> SecurityConfig[SyncGuardRequest]:
    return SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_rate_limiting=False,
        enable_ip_banning=False,
        blocked_user_agents=[BLOCKED],
    )


def _recording_check(
    append: Callable[[str], None],
) -> Callable[[UserAgentCheck, SyncGuardRequest], GuardResponse | None]:
    check = UserAgentCheck.check

    def recording(
        self: UserAgentCheck, request: SyncGuardRequest
    ) -> GuardResponse | None:
        append(request.headers.get("User-Agent", ""))
        return check(self, request)

    return recording


def create_app() -> WSGIHandler:
    settings.ROOT_URLCONF = __name__
    settings.GUARD_SECURITY_CONFIG = _config()
    sink = os.environ.get(SINK_ENV)
    if sink:

        def append(value: str) -> None:
            with open(sink, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(value) + "\n")

        mock.patch.object(UserAgentCheck, "check", _recording_check(append)).start()
    return get_wsgi_application()


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port: int = probe.getsockname()[1]
    return port


def _command(port: int) -> list[str]:
    return [
        sys.executable,
        "-m",
        "gunicorn",
        "--bind",
        f"127.0.0.1:{port}",
        "--workers",
        "1",
        "tests.test_user_agent_header_lines:create_app()",
    ]


class _Reply(NamedTuple):
    status: int
    engine_received: list[str]


class _Server:
    def __init__(self, directory: Path) -> None:
        self.sink = directory / "engine-user-agents.jsonl"
        self.sink.touch()
        self.port = _free_port()
        self._log = (directory / "gunicorn.log").open("wb")
        self._process = subprocess.Popen(
            _command(self.port),
            cwd=ROOT,
            env={
                **os.environ,
                SINK_ENV: str(self.sink),
                "DJANGO_SETTINGS_MODULE": "tests.settings",
            },
            stdout=self._log,
            stderr=subprocess.STDOUT,
        )
        self._read = 0

    def wait_until_listening(self) -> None:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            assert self._process.poll() is None, "the server exited at start"
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
                return
            except OSError:
                time.sleep(0.1)
        raise AssertionError("the server never listened")

    def stop(self) -> None:
        self._process.terminate()
        self._process.wait(timeout=20)
        self._log.close()

    def _engine_received_since_the_last_call(self) -> list[str]:
        lines = self.sink.read_text().splitlines()
        new = [json.loads(line) for line in lines[self._read :]]
        self._read = len(lines)
        return new

    def send_lines(self, *lines: str) -> _Reply:
        head = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        head += "".join(f"User-Agent: {line}\r\n" for line in lines)
        with socket.create_connection(("127.0.0.1", self.port), timeout=20) as client:
            client.sendall((head + "Connection: close\r\n\r\n").encode("ascii"))
            reply = b""
            while chunk := client.recv(65536):
                reply += chunk
        return _Reply(
            int(reply.split(b" ", 2)[1]), self._engine_received_since_the_last_call()
        )


@pytest.fixture(scope="module")
def server(tmp_path_factory: pytest.TempPathFactory) -> Iterator[_Server]:
    running = _Server(tmp_path_factory.mktemp("ua-lines"))
    try:
        running.wait_until_listening()
        yield running
    finally:
        running.stop()


def test_gunicorn_a_second_line_naming_a_blocked_agent_is_blocked(
    server: _Server,
) -> None:
    reply = server.send_lines("Mozilla/5.0", BLOCKED)

    assert reply.engine_received == [f"Mozilla/5.0{SEPARATOR}{BLOCKED}"]
    assert reply.status == 403


def test_gunicorn_two_300_octet_lines_are_blocked_as_over_length(
    server: _Server,
) -> None:
    first, second = "a" * 300, "b" * 300

    reply = server.send_lines(first, second)

    assert reply.engine_received == [first + SEPARATOR + second]
    assert len(reply.engine_received[0]) == 601 > OVER_LENGTH_OCTETS
    assert reply.status == 403


def test_gunicorn_one_300_octet_line_passes(server: _Server) -> None:
    line = "a" * 300

    reply = server.send_lines(line)

    assert reply.engine_received == [line]
    assert reply.status == 200


@pytest.mark.parametrize(
    ("combined", "expected_status"), [(511, 200), (512, 200), (513, 403)]
)
def test_gunicorn_the_block_starts_above_512_combined_octets(
    server: _Server, combined: int, expected_status: int
) -> None:
    first = "a" * 300
    second = "b" * (combined - 300 - len(SEPARATOR))

    reply = server.send_lines(first, second)

    assert [len(value) for value in reply.engine_received] == [combined]
    assert reply.status == expected_status


@pytest.fixture
def engine_received(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    received: list[str] = []
    monkeypatch.setattr(UserAgentCheck, "check", _recording_check(received.append))
    return received


def _asgi_status(*lines: str) -> int:
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "query_string": b"",
        "headers": [(b"host", b"testserver")]
        + [(b"user-agent", line.encode("ascii")) for line in lines],
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
        "scheme": "http",
        "http_version": "1.1",
        "root_path": "",
    }
    sent: list[Mapping[str, object]] = []

    body_sent = False

    async def receive() -> dict[str, object]:
        nonlocal body_sent
        if not body_sent:
            body_sent = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await asyncio.Event().wait()
        raise AssertionError("the client never disconnects in this test")

    async def send(message: Mapping[str, object]) -> None:
        sent.append(message)

    with override_settings(ROOT_URLCONF=__name__, GUARD_SECURITY_CONFIG=_config()):
        asyncio.run(ASGIHandler()(scope, receive, send))
    return int(str(sent[0]["status"]))


def test_asgi_a_second_line_naming_a_blocked_agent_is_blocked(
    engine_received: list[str],
) -> None:
    status = _asgi_status("Mozilla/5.0", BLOCKED)

    assert engine_received == [f"Mozilla/5.0{SEPARATOR}{BLOCKED}"]
    assert status == 403


def test_asgi_two_300_octet_lines_are_blocked_as_over_length(
    engine_received: list[str],
) -> None:
    first, second = "a" * 300, "b" * 300

    status = _asgi_status(first, second)

    assert engine_received == [first + SEPARATOR + second]
    assert len(engine_received[0]) == 601 > OVER_LENGTH_OCTETS
    assert status == 403


def test_asgi_one_300_octet_line_passes(engine_received: list[str]) -> None:
    line = "a" * 300

    status = _asgi_status(line)

    assert engine_received == [line]
    assert status == 200


@pytest.mark.parametrize(
    ("combined", "expected_status"), [(511, 200), (512, 200), (513, 403)]
)
def test_asgi_the_block_starts_above_512_combined_octets(
    engine_received: list[str], combined: int, expected_status: int
) -> None:
    first = "a" * 300
    second = "b" * (combined - 300 - len(SEPARATOR))

    status = _asgi_status(first, second)

    assert [len(value) for value in engine_received] == [combined]
    assert status == expected_status
