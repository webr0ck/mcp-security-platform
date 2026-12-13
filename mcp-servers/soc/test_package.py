import io
import runpy
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import soc_feed

HERE = Path(__file__).resolve().parent


class TestPackage(unittest.TestCase):
    def test_packaged_routes(self) -> None:
        def fake_secret(path: str) -> io.StringIO:
            return io.StringIO("user:fixture" if path.endswith("api-cred") else Path(path).name)

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "profiles"
            subprocess.run(["bash", str(HERE / "package.sh"), str(out)], check=True)
            for source in soc_feed.SOURCES:
                with self.subTest(source=source):
                    backend = out / source / "backend"
                    self.assertEqual(
                        {p.name for p in backend.iterdir()},
                        {"Dockerfile", "server.py", "gateway_auth.py", "soc_feed.py"},
                    )
                    self.assertEqual(
                        (backend / "server.py").read_bytes(),
                        (HERE / "server.py").read_bytes(),
                    )
                    self.assertIn(
                        "ENV SOC_SOURCE=" + source + "\n",
                        (backend / "Dockerfile").read_text(),
                    )
                    path = next((out / source / "front").glob("*front.py"))
                    with (
                        patch("builtins.open", side_effect=fake_secret),
                        patch("ssl.create_default_context"),
                    ):
                        mod = runpy.run_path(str(path))
                    self.assertIs(mod["SOC_ONLY"], True)
                    handler = object.__new__(mod["Front"])
                    handler.client_address = (next(iter(mod["ALLOWED_PEERS"])), 0)
                    handler.path = "/soc"
                    handler.headers = {"Content-Length": "0"}
                    handler._reply = Mock()
                    with patch.object(soc_feed, "respond") as respond:
                        handler.do_POST()
                        respond.assert_not_called()
                        handler._reply.assert_called_once_with(401)
                        handler.headers["Authorization"] = "Bearer token"
                        handler.do_POST()
                        self.assertEqual(respond.call_args.args[1], source)
                    handler.path = "/rpc" if source == "zabbix" else "/idx/wazuh-alerts-*/_search"
                    handler.do_POST()
                    handler._reply.assert_called_with(400)
