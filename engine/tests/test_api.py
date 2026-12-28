import json
import re
import socket
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from friday_engine.ai import ModelStatus
from friday_engine.api import create_app, load_or_create_token
from friday_engine.api.app import WEBUI
from friday_engine.api.security import MAX_BODY
from friday_engine.api.server import bind

PORT = 47615
TOKEN = "ab" * 32
GOOD_ANSWER = json.dumps(
    {
        "facts": [{"text": "It's a bare number.", "signal_ids": ["url.ip_literal_host"]}],
        "uncertainty": [],
        "recommendations": [],
    }
)


class FakeModel:
    state = ModelStatus.READY

    def status(self) -> ModelStatus:
        return self.state

    def answer(self, system: str, user: str, schema: dict[str, Any]) -> str:
        if self.state is not ModelStatus.READY:
            raise ConnectionRefusedError
        return GOOD_ANSWER


class NoProvider:
    name = "fake"

    def is_listed(self, domain: str) -> bool:
        raise AssertionError("no lookup expected")


@pytest.fixture
def model() -> FakeModel:
    return FakeModel()


@pytest.fixture
def opened() -> list[str]:
    return []


@pytest.fixture
def client(tmp_path: Path, model: FakeModel, opened: list[str]) -> Iterator[TestClient]:
    def open_page(url: str) -> bool:
        opened.append(url)
        return True

    app = create_app(
        tmp_path / "friday.db",
        TOKEN,
        PORT,
        provider=NoProvider(),
        model_for=lambda _: model,
        open_page=open_page,
    )
    with TestClient(
        app,
        base_url=f"http://127.0.0.1:{PORT}",
        headers={"Authorization": f"Bearer {TOKEN}"},
        raise_server_exceptions=False,
    ) as c:
        yield c


def check(client: TestClient, url: str = "http://192.0.2.10/") -> dict[str, Any]:
    reply = client.post("/api/check/url", json={"url": url})
    assert reply.status_code == 200
    finding: dict[str, Any] = reply.json()["finding"]
    return finding


# ---------- who gets in (AC-4) ----------


@pytest.mark.parametrize("value", ["", "Bearer ", "Bearer wrong", f"Basic {TOKEN}", TOKEN, "é"])
def test_a_wrong_token_is_refused(client: TestClient, value: str) -> None:
    reply = client.get("/api/status", headers={"Authorization": value.encode()})
    assert reply.status_code == 401


def test_every_api_route_needs_the_token(client: TestClient) -> None:
    del client.headers["Authorization"]
    paths = {r.path for r in client.app.routes if r.path.startswith("/api/")}  # type: ignore[attr-defined]
    assert len(paths) > 10
    for path in [*paths, "/api/nothing-here"]:
        assert client.get(path).status_code == 401


@pytest.mark.parametrize("host", ["evil.example", "127.0.0.1", "127.0.0.1:1", "0.0.0.0:47615", ""])
def test_other_host_names_are_refused(client: TestClient, host: str) -> None:
    for path in ("/api/status", "/"):
        assert client.get(path, headers={"Host": host}).status_code == 400


@pytest.mark.parametrize("origin", ["https://evil.example", "null", "http://127.0.0.1:3000"])
def test_other_origins_are_refused_without_cors_headers(client: TestClient, origin: str) -> None:
    for reply in (
        client.get("/api/status", headers={"Origin": origin}),
        client.options(
            "/api/settings",
            headers={"Origin": origin, "Access-Control-Request-Method": "PATCH"},
        ),
    ):
        assert reply.status_code == 403
        assert not any(h.startswith("access-control") for h in reply.headers)


def test_only_json_bodies(client: TestClient) -> None:
    for kind in ("text/plain", "application/x-www-form-urlencoded", "multipart/form-data"):
        reply = client.post("/api/check/url", content=b"{}", headers={"Content-Type": kind})
        assert reply.status_code == 415


def test_large_and_unsized_bodies_are_refused(client: TestClient) -> None:
    headers = {"Content-Type": "application/json"}
    big = b" " * (MAX_BODY + 1)
    assert client.post("/api/check/url", content=big, headers=headers).status_code == 413
    chunks = iter([b"{", b"}"])
    assert client.post("/api/check/url", content=chunks, headers=headers).status_code == 411


@pytest.mark.parametrize(
    "body", [b"", b"nope", b"[]", b"{}", b'{"url": 5}', b'{"url": "s3cret-x", "extra": 1}']
)
def test_malformed_bodies_get_a_plain_422(client: TestClient, body: bytes) -> None:
    reply = client.post(
        "/api/check/url", content=body, headers={"Content-Type": "application/json"}
    )
    assert reply.status_code == 422
    assert reply.json() == {"error": "the request isn't valid"}


def test_security_headers_are_on_everything(client: TestClient) -> None:
    for reply in (client.get("/"), client.get("/api/status"), client.get("/api/x", headers={})):
        assert "script-src 'self'" in reply.headers["content-security-policy"]
        assert "unsafe" not in reply.headers["content-security-policy"]
        assert reply.headers["x-content-type-options"] == "nosniff"


def test_errors_and_logs_never_show_the_token(
    client: TestClient, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("DEBUG")
    check(client)
    (tmp_path / "friday.db").write_bytes(b"broken" * 1000)
    for suffix in ("-wal", "-shm"):
        (tmp_path / f"friday.db{suffix}").unlink(missing_ok=True)
    reply = client.get("/api/findings")
    assert reply.status_code == 500
    assert "Traceback" not in reply.text
    assert TOKEN not in reply.text + caplog.text
    assert "192.0.2.10" not in caplog.text


def test_no_api_docs_are_served(client: TestClient) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_token_file(tmp_path: Path) -> None:
    path = tmp_path / "d" / "api-token"
    token = load_or_create_token(path)
    assert re.fullmatch("[0-9a-f]{64}", token)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    path.chmod(0o644)
    assert load_or_create_token(path) == token
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    path.write_text("short")
    with pytest.raises(ValueError, match="damaged"):
        load_or_create_token(path)


def test_only_loopback_can_be_bound() -> None:
    for host in ("0.0.0.0", "", "::", "192.168.1.5"):  # noqa: S104
        with pytest.raises(ValueError):
            bind(host, 0)
    with bind("127.0.0.1", 0) as sock:
        address, port = sock.getsockname()
        assert address == "127.0.0.1"
        sock.listen()
        with pytest.raises(OSError, match="already running"):
            bind("127.0.0.1", port)
        assert isinstance(sock, socket.socket)


# ---------- what it does ----------


def test_check_then_read_back(client: TestClient) -> None:
    finding = check(client, "http://192.0.2.10/a?token=s3cret#x")
    assert finding["subject"]["value_redacted"] == "http://192.0.2.10/a?token"
    assert client.get(f"/api/findings/{finding['id']}").json()["finding"] == finding
    assert client.get("/api/findings").json() == [finding]
    assert client.get("/api/findings?verdict=not_detected").json() == []
    assert client.get("/api/status").json()["findings"] == 1


def test_missing_and_invalid_ids(client: TestClient) -> None:
    nobody = "6f1c2b9e-3d4a-4f8e-9b7a-2c5d1e0f3a41"
    assert client.get(f"/api/findings/{nobody}").status_code == 404
    assert client.get("/api/findings/1%20OR%201=1").status_code == 422


def test_file_check(client: TestClient) -> None:
    body = {"name": "a.pdf.exe", "size": 2, "sha256": "0" * 64, "head_hex": "4d5a"}
    reply = client.post("/api/check/file", json=body).json()
    assert reply["finding"]["verdict"] == "suspicious"
    assert client.post("/api/check/file", json={**body, "contents": "x"}).status_code == 422


def test_explanations(client: TestClient, model: FakeModel) -> None:
    path = f"/api/findings/{check(client)['id']}"
    off = client.post(f"{path}/explanation", json={})
    assert off.status_code == 503
    assert "AI explanations unavailable" in off.json()["error"]

    client.patch("/api/settings", json={"changes": {"ai_enabled": True}})
    model.state = ModelStatus.UNREACHABLE  # AC-5
    assert client.get("/api/status").json()["ai"] == "unreachable"
    assert client.post(f"{path}/explanation", json={}).status_code == 503
    assert check(client, "http://192.0.2.11/")["verdict"] == "suspicious"

    model.state = ModelStatus.READY
    before = client.get(path).json()["finding"]
    assert client.post(f"{path}/explanation", json={}).status_code == 200
    after = client.get(path).json()
    assert after["finding"] == before
    assert after["explanation"]["facts"]
    assert "bare number" in client.get(f"{path}/report").text


def test_actions_need_a_separate_approval(client: TestClient, opened: list[str]) -> None:
    finding = check(client)
    body = {"finding_id": finding["id"], "action": "open_guidance"}
    bad = client.post("/api/actions", json={**body, "params": {"guide_id": "https_evil"}})
    assert bad.status_code == 422
    made = client.post("/api/actions", json={**body, "params": {"guide_id": "apple_phishing"}})
    assert made.status_code == 201
    assert opened == []
    decision = f"/api/actions/{made.json()['id']}/decision"
    assert client.post(decision, json={"approve": "yes"}).status_code == 422
    assert client.post(decision, json={"approve": True}).json()["status"] == "done"
    assert len(opened) == 1
    assert client.post(decision, json={"approve": True}).status_code == 409


def test_actions_outside_the_allowlist(client: TestClient) -> None:
    body = {"finding_id": check(client)["id"], "action": "run_command"}
    assert client.post("/api/actions", json=body).status_code == 422


def test_mark_as_fine_and_undo(client: TestClient) -> None:
    finding = check(client)
    body = {"finding_id": finding["id"], "action": "mark_benign"}
    made = client.post("/api/actions", json=body).json()
    client.post(f"/api/actions/{made['id']}/decision", json={"approve": True})
    assert [s["host"] for s in client.get("/api/suppressions").json()] == ["192.0.2.10"]
    undo = {"host": "192.0.2.10"}
    assert client.request("DELETE", "/api/suppressions", json=undo).status_code == 200
    assert client.request("DELETE", "/api/suppressions", json=undo).status_code == 404


def test_feedback(client: TestClient) -> None:
    path = f"/api/findings/{check(client)['id']}/feedback"
    assert client.put(path, json={"feedback": "incorrect"}).json()["user_feedback"] == "incorrect"
    assert client.put(path, json={"feedback": "benign"}).status_code == 422


def test_settings(client: TestClient) -> None:
    changed = client.patch("/api/settings", json={"changes": {"retention_days": 7}})
    assert changed.json()["retention_days"] == 7
    for bad in (
        {"llm_endpoint": "http://evil.example:80"},
        {"retention_days": 0},
        {"telemetry": True},
        {"llm_model": "a b"},
        {},
    ):
        assert client.patch("/api/settings", json={"changes": bad}).status_code == 422
    assert client.get("/api/settings").json() == changed.json()


def test_export_and_delete_all(client: TestClient) -> None:
    check(client)
    assert client.get("/api/export").json()["findings"]
    assert client.post("/api/delete-all", json={}).status_code == 422
    assert client.post("/api/delete-all", json={"confirm": "delete everything"}).status_code == 200
    assert client.get("/api/findings").json() == []
    [entry] = client.get("/api/audit").json()
    assert entry["event"] == "all_data_deleted"


def test_device(client: TestClient) -> None:
    assert set(client.get("/api/device").json()) == {"checks", "listeners"}


# ---------- the page ----------


def test_the_page_is_served_and_self_contained(client: TestClient) -> None:
    del client.headers["Authorization"]
    page = client.get("/").text
    for name in re.findall(r'(?:src|href)="([^"#]+)"', page):
        assert "//" not in name
        assert client.get(f"/{name}").status_code == 200


def test_the_page_never_parses_data_as_html() -> None:
    script = (WEBUI / "app.js").read_text(encoding="utf-8")
    for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert bad not in script


def test_the_wording_never_overclaims() -> None:
    """T25: no result is ever called safe or malicious."""
    text = (WEBUI / "app.js").read_text(encoding="utf-8")
    text += (WEBUI / "index.html").read_text(encoding="utf-8")
    assert "malicious" not in text.lower()
    assert re.findall(r"[^.]*\bsafe\b[^.]*", text) == [
        " No detection system can guarantee that something is safe, and\n"
        "      Friday doesn't replace your antivirus"
    ]
