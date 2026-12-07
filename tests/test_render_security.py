"""Output encoding regressions and a guard against new React raw-HTML sinks."""
import unittest
from pathlib import Path

from src.render_security import html_text, chart_text


class TestRenderSecurity(unittest.TestCase):
    def test_html_text_escapes_markup_and_existing_entities(self):
        self.assertEqual(html_text('<img src="x"> &lt; \''),
                         '&lt;img src=&quot;x&quot;&gt; &amp;lt; &#x27;')

    def test_chart_labels_encode_markup_without_mutating_other_values(self):
        self.assertEqual(chart_text("<b>probe</b>"), "&lt;b&gt;probe&lt;/b&gt;")
        self.assertEqual(chart_text("192.0.2.1"), "192.0.2.1")
        self.assertIsNone(chart_text(None))
        self.assertEqual(chart_text(12), 12)

    def test_react_does_not_introduce_direct_html_sinks(self):
        # Narrow regression guard, not a comprehensive JavaScript security scanner.
        root = Path(__file__).resolve().parents[1] / "frontend" / "src"
        for path in root.rglob("*"):
            if path.suffix not in (".ts", ".tsx", ".js", ".jsx"):
                continue
            source = path.read_text(encoding="utf-8")
            for token in ("dangerouslySetInnerHTML", ".innerHTML", ".outerHTML",
                          "insertAdjacentHTML", "document.write(", "srcDoc="):
                with self.subTest(file=path.name, sink=token):
                    self.assertNotIn(token, source)
