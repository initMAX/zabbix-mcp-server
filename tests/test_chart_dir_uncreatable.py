"""A chart directory that cannot be created (review 2026-12-11, finding 2).

The store turned a failed write into a ChartStoreError, which graph_render
answers with the picture when the link was only the server's default. A
directory that could not be CREATED (a read-only parent, a file where the
parent should be) raised a raw OSError instead: the call failed with
"Unexpected error: [Errno 13] ..." and the path went to the model.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from fake_zabbix import TINY_PNG  # noqa: E402

from zabbix_mcp.api import extensions  # noqa: E402
from zabbix_mcp.charts import ChartStore, ChartStoreError  # noqa: E402


class _Manager:

    config = None

    def call(self, server_name, method, params):
        # the graph exists (graph_render asks before it renders)
        return [{"graphid": "42", "name": "CPU", "hosts": []}] if method == "graph.get" else []

    def caller_token(self, server_name):
        return None

    def get_server_config(self, server_name):
        return SimpleNamespace(url="https://zabbix.example.com", api_token="t", verify_ssl=True,
                               frontend_username="", frontend_password="")

    def _get_client(self, server_name):
        return SimpleNamespace()


def _frontend(request, timeout=None, context=None):
    return SimpleNamespace(read=lambda: TINY_PNG, headers={"Content-Type": "image/png"})


class _Case(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="zmcp-chartdir-")
        self.root = Path(self.tmp.name)
        self.locked: list[Path] = []

    def tearDown(self):
        for path in self.locked:
            os.chmod(path, 0o700)
        self.tmp.cleanup()

    def under_a_file(self) -> ChartStore:
        blocker = self.root / "file"
        blocker.write_text("x")
        return ChartStore(blocker / "charts")

    def under_a_read_only_parent(self) -> ChartStore:
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root writes into a read-only directory")
        parent = self.root / "ro"
        parent.mkdir()
        os.chmod(parent, 0o555)
        self.locked.append(parent)
        return ChartStore(parent / "state" / "charts")

    def render(self, store: ChartStore, **kwargs):
        def keep(png, meta):
            entry = store.put(png, ttl_s=600, **meta)
            return {"url": f"https://mcp.example.com/charts/{entry.id}.png"}
        with mock.patch.object(extensions.urllib.request, "urlopen", _frontend):
            return json.loads(extensions.graph_render(_Manager(), "main", graphid="42", store=keep, **kwargs))


class TestTheStoreSaysItInItsOwnError(_Case):

    def check(self, store: ChartStore):
        with self.assertLogs("zabbix_mcp.charts", level="ERROR") as logs:
            with self.assertRaises(ChartStoreError) as caught:
                store.put(TINY_PNG, ttl_s=60)
        self.assertIn("cannot be written to the server's data directory", str(caught.exception))
        self.assertNotIn(str(self.root), str(caught.exception), "the path stays in the server log")
        self.assertIn(str(store.directory), "\n".join(logs.output))

    def test_a_file_where_the_parent_should_be(self):
        self.check(self.under_a_file())

    def test_a_parent_that_is_read_only(self):
        self.check(self.under_a_read_only_parent())

    def test_the_store_works_once_the_directory_can_be_made(self):
        store = self.under_a_read_only_parent()
        with self.assertLogs("zabbix_mcp.charts", level="ERROR"):
            with self.assertRaises(ChartStoreError):
                store.put(TINY_PNG, ttl_s=60)
        os.chmod(self.root / "ro", 0o700)
        entry = store.put(TINY_PNG, ttl_s=60)
        self.assertEqual(store.get(entry.id)[0], TINY_PNG)


class TestGraphRenderGivesWayToThePicture(_Case):

    def check_default_link(self, store: ChartStore):
        with self.assertLogs("zabbix_mcp", level="WARNING"):
            answer = self.render(store, store_fallback=True)
        self.assertNotIn("error", answer)
        self.assertTrue(answer["image"].startswith("data:image/png;base64,"))
        self.assertIn("cannot be written to the server's data directory", answer["note"])
        self.assertNotIn(str(self.root), json.dumps(answer))

    def test_a_default_link_under_a_file(self):
        self.check_default_link(self.under_a_file())

    def test_a_default_link_under_a_read_only_parent(self):
        self.check_default_link(self.under_a_read_only_parent())

    def test_a_link_that_was_asked_for_is_refused_without_the_path(self):
        with self.assertLogs("zabbix_mcp", level="ERROR"):
            answer = self.render(self.under_a_file())
        self.assertIn("cannot be written to the server's data directory", answer["error"])
        self.assertNotIn("Unexpected error", answer["error"])
        self.assertNotIn(str(self.root), json.dumps(answer))


if __name__ == "__main__":
    unittest.main()
