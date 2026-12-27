"""Transport invariants for the Dark Factory gateway."""

from pathlib import Path

import pytest

pytestmark = pytest.mark.security

CONFIG = Path(__file__).resolve().parents[1] / "nginx" / "conf.d" / "mcp-df.conf"
PUBLIC, PRIVATE = CONFIG.read_text().split("listen 8445 ssl proxy_protocol;")
ROUTE = PRIVATE.split("location = /mcp {")[1].split("\n    }")[0]


def test_exact_path_and_subject():
    assert "location = /mcp" not in PUBLIC
    assert "ssl_verify_client      on;" in PRIVATE
    assert "location /mcp" not in PRIVATE
    assert 'if ($request_uri != "/mcp") { return 404; }' in ROUTE
    assert "if ($ssl_client_verify != SUCCESS) { return 403; }" in ROUTE
    assert 'if ($ssl_client_s_dn !~ "^CN=df-clean-publisher$") { return 403; }' in ROUTE
    assert "allow 10.77.90.10;\n        deny all;" in ROUTE
    assert "location / { return 404; }" in PRIVATE


def test_identity_and_no_retry():
    assert "X-Client-Cert-CN  $client_cert_cn;" in ROUTE
    assert "include /etc/nginx/secrets/gateway-secret.conf;" in ROUTE
    assert "proxy_next_upstream off;" in ROUTE
    assert "proxy_pass $upstream_proxy;" in ROUTE
    for header in ("Authorization", "Cookie", "X-API-Key"):
        assert ["proxy_set_header", header, '"";'] in [s.split() for s in ROUTE.splitlines()]
