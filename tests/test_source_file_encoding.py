"""configuration_import source_file that is not UTF-8 text.

The file was read in text mode inside ``with os.fdopen(fd)``; the
UnicodeDecodeError (a ValueError) left the with block, which closed the
descriptor, and the ``except ValueError`` handler closed it a second time.
The caller got ``OSError [Errno 9] Bad file descriptor`` (the tool said only
"API call failed ... Check server logs") instead of the reason, and the
second close could hit a descriptor another thread had just opened.
"""

import os
import tempfile
import unittest
from unittest import mock

from zabbix_mcp.server import _resolve_source_file


class TestSourceFileNotUtf8(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def _file(self, name: str, data: bytes) -> str:
        path = os.path.join(self.dir, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def test_latin1_yaml_is_a_clear_value_error(self):
        path = self._file("t.yaml", "zabbix_export:\n  # Teplota místnosti\n".encode("latin-1"))
        with self.assertRaises(ValueError) as ctx:
            _resolve_source_file({"source_file": path}, allowed_import_dirs=[self.dir])
        self.assertIn("UTF-8", str(ctx.exception))

    def test_utf16_xml_is_a_clear_value_error(self):
        path = self._file("t.xml", "<zabbix_export/>".encode("utf-16"))
        with self.assertRaises(ValueError) as ctx:
            _resolve_source_file({"source_file": path}, allowed_import_dirs=[self.dir])
        self.assertIn("UTF-8", str(ctx.exception))

    def test_descriptor_closed_exactly_once(self):
        path = self._file("t.yaml", b"x: \xed\n")
        real_close = os.close
        real_fdopen = os.fdopen
        calls = []
        wrapped = []

        def spy(fd):
            calls.append(fd)
            return real_close(fd)

        def spy_fdopen(fd, *args, **kwargs):
            wrapped.append(fd)
            return real_fdopen(fd, *args, **kwargs)

        with mock.patch("os.close", side_effect=spy), mock.patch("os.fdopen", side_effect=spy_fdopen):
            with self.assertRaises(ValueError):
                _resolve_source_file({"source_file": path}, allowed_import_dirs=[self.dir])
        # (os.close is still called for the directory the file is opened from)
        self.assertEqual(len(wrapped), 1)
        self.assertNotIn(wrapped[0], calls,
                         "the file object closes the descriptor; a second os.close is one too many")

    def test_not_a_regular_file_still_refused_and_closed(self):
        sub = os.path.join(self.dir, "sub")
        os.mkdir(sub)
        before = len(os.listdir("/dev/fd")) if os.path.isdir("/dev/fd") else None
        with self.assertRaises(ValueError) as ctx:
            _resolve_source_file({"source_file": sub}, allowed_import_dirs=[self.dir])
        self.assertIn("regular file", str(ctx.exception))
        if before is not None:
            self.assertEqual(len(os.listdir("/dev/fd")), before)

    def test_utf8_text_unchanged(self):
        text = "zabbix_export:\r\n  name: 'Teplota místnosti'\r\n"
        path = self._file("t.yaml", text.encode("utf-8"))
        out = _resolve_source_file({"source_file": path}, allowed_import_dirs=[self.dir])
        # text mode as before: universal newlines
        self.assertEqual(out["source"], text.replace("\r\n", "\n"))
        self.assertEqual(out["format"], "yaml")


if __name__ == "__main__":
    unittest.main()
