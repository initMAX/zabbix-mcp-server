"""A custom report template ([report_templates.*]) must be what the PDF is rendered from.

Before: a custom template named like a built-in file (availability.html, base.html)
was found in the built-in directory first, and any other name was refused by
report_generate (report_type only takes built-in types) - so no custom template
ever reached a PDF. The PDF step itself (weasyprint) is replaced by the HTML here.
"""

import shutil
import tempfile
import unittest
from pathlib import Path
import unittest.mock

import zabbix_mcp.reporting.engine as eng


class TestCustomTemplates(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)
        for patcher in (unittest.mock.patch.object(eng, "CUSTOM_TEMPLATE_DIR", self.dir),
                        unittest.mock.patch.object(eng, "REPORTING_AVAILABLE", True)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _engine(self, names):
        for name in names:
            (self.dir / f"{name}.html").write_text(
                '{% extends "base.html" %}{% block content %}<p>CUSTOM-' + name + '</p>{% endblock %}',
                encoding="utf-8")
        engine = eng.ReportEngine()
        engine.load_custom_templates({n: {"template_file": str(self.dir / f"{n}.html")} for n in names})
        engine.render_pdf = engine.render_html  # no weasyprint in the unit run
        return engine

    def test_custom_named_like_a_builtin_replaces_it(self):
        engine = self._engine(["availability"])
        html = engine.generate_report("availability", {"availability_pct": 99.0})
        self.assertIn("CUSTOM-availability", html)

    def test_custom_template_by_name_renders_the_report_type_data(self):
        engine = self._engine(["my_custom"])
        html = engine.generate_report("availability", {"availability_pct": 99.0}, template="my_custom")
        self.assertIn("CUSTOM-my_custom", html)
        self.assertEqual(engine.custom_templates, ["my_custom"])

    def test_builtin_untouched_without_template(self):
        engine = self._engine(["my_custom"])
        html = engine.generate_report("backup", {})
        self.assertNotIn("CUSTOM-", html)

    def test_unknown_template_refused(self):
        engine = self._engine([])
        with self.assertRaises(ValueError):
            engine.generate_report("availability", {}, template="availability")


if __name__ == "__main__":
    unittest.main()
