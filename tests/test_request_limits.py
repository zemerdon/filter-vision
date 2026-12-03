"""Adversarial request-framing and upload tests, no live network or mail."""
from __future__ import annotations

import re

from filter_vision.analysis import MAX_TOTAL_BYTES
from filter_vision.request_limits import (
    MAX_UPLOAD_REQUEST_BYTES,
    MAX_OTHER_REQUEST_BYTES,
)
from fastapi.testclient import TestClient


def test_streamed_oversized_upload_rejected_before_multipart_parser(app, monkeypatch):
    import starlette.formparsers

    calls = []
    parse = starlette.formparsers.MultiPartParser.parse

    async def checked(self):
        calls.append("called")
        return await parse(self)

    monkeypatch.setattr(starlette.formparsers.MultiPartParser, "parse", checked)
    boundary = b"fv-synthetic-stream"
    def stream():
        yield (b"--" + boundary +
               b'\r\nContent-Disposition: form-data; name="csrf"\r\n\r\n'
               b"invalid\r\n")
        yield (b"--" + boundary +
               b'\r\nContent-Disposition: form-data; name="files";'
               b' filename="synthetic.eml"\r\n'
               b"Content-Type: message/rfc822\r\n\r\n")
        # No Content-Length: this is the audit-reproduced failure mode.
        # Exactly enough synthetic data to pass the cap in bounded chunks.
        for _ in range(12):
            yield b"X" * (1024 * 1024)
        yield b"\r\n--" + boundary + b"--\r\n"
    with TestClient(app, base_url="https://filter-vision",
                    client=("192.168.1.69", 50000)) as c:
        response = c.post(
            "/analyze", content=stream(), follow_redirects=False,
            headers={"Content-Type": "multipart/form-data; boundary=" + boundary.decode(),
                     "Transfer-Encoding": "chunked"})
    assert response.status_code == 413
    assert calls == [], "multipart parser must not read an oversized body"
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert MAX_UPLOAD_REQUEST_BYTES > MAX_TOTAL_BYTES


def test_declared_oversized_request_denied_without_consuming_body(client):
    # Also covers the cheaper Content-Length preflight, before any receive.
    response = client.post(
        "/analyze", content=b"not-parsed", follow_redirects=False,
        headers={"Content-Length": str(MAX_UPLOAD_REQUEST_BYTES + 1)})
    assert response.status_code == 413


def test_nonupload_oversized_chunked_form_denied_preparser(app):
    with TestClient(app, base_url="https://filter-vision",
                    client=("192.168.1.69", 50000)) as c:
        response = c.post(
            "/rules", content=(b"test" * (64 * 1024) for _ in range(2)),
            headers={"Transfer-Encoding": "chunked",
                     "Content-Type": "application/x-www-form-urlencoded"})
    assert response.status_code == 413


def test_request_header_limits_and_conflicting_framing(client):
    assert client.post(
        "/rules", content=b"abc",
        headers={"Content-Length": "not-a-number"}).status_code == 400
    assert client.post(
        "/rules", content=b"abc",
        headers={"Content-Length": "3", "Transfer-Encoding": "chunked"}
    ).status_code == 400
    assert client.post(
        "/rules", content=b"abc",
        headers={"X-Synthetic-Audit": "A" * (32 * 1024)}).status_code == 431
    assert client.get("/rules", headers={"Content-Length": "1"}).status_code == 413
    # No request may present two different Host identities to the CSRF gate.
    double_host = client.get("/rules", headers=[
        ("host", "filter-vision"), ("HOST", "attacker.invalid")])
    assert double_host.status_code == 400


def test_normal_upload_and_csrf_work_with_bounded_replay(signed_in):
    client, csrf = signed_in
    sample = (b"From: test <sample@example.net>\r\n"
              b"Subject: Synthetic test\r\n"
              b"MIME-Version: 1.0\r\n\r\nSynthetic body")
    response = client.post(
        "/analyze", data={"csrf": csrf},
        files=[("files", ("one.eml", sample, "message/rfc822"))],
        follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/analyze"
    assert client.get("/analyze").status_code == 200
    assert client.post(
        "/analyze", data={"csrf": "invalid"},
        files=[("files", ("one.eml", sample, "message/rfc822"))]
    ).status_code == 403


def test_larger_than_file_limit_but_within_request_limit_rejected(signed_in):
    client, csrf = signed_in
    sample = b"X" * (2 * 1024 * 1024 + 1)
    response = client.post(
        "/analyze", data={"csrf": csrf},
        files={"files": ("too-big.eml", sample, "message/rfc822")})
    assert response.status_code == 400


def test_healthy_ordinary_pages_and_secure_headers(client):
    for path in ("/healthz", "/accounts", "/rules", "/settings"):
        response = client.get(path)
        assert response.status_code == 200
        assert response.headers.get("cache-control") == "no-store"
        assert response.headers["x-content-type-options"] == "nosniff"
