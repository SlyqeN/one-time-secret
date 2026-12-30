"""Structural accessibility and design contract for Secretik 2.0; stdlib only."""
from html.parser import HTMLParser
from pathlib import Path
import re
import unittest

WEB = Path(__file__).resolve().parents[1] / 'internal/server/web'


class Elements(HTMLParser):
    VOID_ELEMENTS = {'area', 'base', 'br', 'col', 'embed', 'hr', 'img',
                     'input', 'link', 'meta', 'param', 'source', 'track', 'wbr'}

    def __init__(self, text):
        super().__init__()
        self.elements = []
        self.ids = {}
        self.tags = {}
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.elements.append((tag, attrs))
        if 'id' in attrs:
            self.ids[attrs['id']] = attrs
            self.tags[attrs['id']] = tag


class DesignTests(unittest.TestCase):
    def setUp(self):
        self.html = (WEB / 'index.html').read_text()
        self.css = (WEB / 'app.css').read_text()
        self.js = (WEB / 'js/main.js').read_text()
        self.document = Elements(self.html)
        self.elements = self.document.elements
        self.ids = self.document.ids

    def test_all_application_templates_exist(self):
        for tpl_id in ('tpl-create', 'tpl-open', 'tpl-login', 'tpl-register',
                       'tpl-my', 'tpl-admin', 'tpl-scan', 'tpl-notfound'):
            self.assertIn(tpl_id, self.ids)
            self.assertEqual(self.document.tags[tpl_id], 'template')

    def test_accessible_navigation_and_dialogs(self):
        self.assertIn('view', self.ids)
        self.assertEqual(self.ids['toast'].get('aria-live'), 'polite')
        for dlg_id in ('confirm-dialog', 'form-dialog'):
            self.assertIn(dlg_id, self.ids)
            self.assertEqual(self.document.tags[dlg_id], 'dialog')
            self.assertIn(self.ids[dlg_id].get('aria-labelledby'), self.ids)

    def test_no_dummy_links_or_remote_design_dependencies(self):
        for tag, attrs in self.elements:
            if tag == 'a':
                self.assertNotIn(attrs.get('href'), ('', '#', None))
            if tag in ('link', 'script'):
                url = attrs.get('href') or attrs.get('src') or ''
                self.assertFalse(url.startswith(('https://', 'http://', '//')), url)
        self.assertNotIn('@import', self.css)
        self.assertNotIn('gradient(', self.css)
        self.assertIn(':focus-visible', self.css)
        self.assertIn('prefers-reduced-motion', self.css)

    def test_functional_surface_has_responsive_accessible_states(self):
        for hook in ('.sheet', '.btn:disabled', '[aria-busy="true"]', '[aria-invalid="true"]',
                     '[hidden]', '.feedback-error', '.qr-frame', 'scroll-margin-top',
                     'safe-area-inset', 'touch-action: manipulation',
                     'overscroll-behavior: contain', 'text-wrap: balance'):
            self.assertTrue(hook in self.css, f'Missing CSS contract: {hook}')
        self.assertNotIn('text-transform: uppercase', self.css)
        self.assertNotRegex(self.css, r'transition\s*:\s*all\b')
        self.assertIn('min-height: 44px', self.css)
        self.assertRegex(self.css, r'@media\s*\(max-width:\s*(?:480|520)px\)')

    def test_font_is_licensed_local_and_preloaded(self):
        self.assertIn("font-family: 'Golos Text'", self.css)
        self.assertIn('font-display: swap', self.css)
        self.assertIn("url('/fonts/GolosText-Variable.woff2')", self.css)
        font = WEB / 'fonts/GolosText-Variable.woff2'
        self.assertTrue(font.is_file())
        self.assertEqual(font.read_bytes()[:4], b'wOF2')
        license_path = WEB / 'fonts/OFL.txt'
        self.assertTrue(license_path.is_file())
        self.assertIn('SIL OPEN FONT LICENSE Version 1.1', license_path.read_text())
        self.assertTrue(any(tag == 'link' and attrs.get('rel') == 'preload'
                            and attrs.get('as') == 'font'
                            and attrs.get('href') == '/fonts/GolosText-Variable.woff2'
                            for tag, attrs in self.elements))

    def test_pwa_manifest_and_offline_qr_decoder_present(self):
        self.assertTrue((WEB / 'manifest.webmanifest').is_file())
        self.assertTrue((WEB / 'sw.js').is_file())
        self.assertTrue((WEB / 'icons/icon.svg').is_file())
        self.assertTrue((WEB / 'vendor/jsQR.js').is_file())

    def test_javascript_static_ids_exist_in_html(self):
        all_html_ids = set(re.findall(r'id=["\']([^"\']+)["\']', self.html))
        all_js_dynamic_ids = set(re.findall(r'id=["\']([^"\']+)["\']', self.js))
        known_ids = all_html_ids | all_js_dynamic_ids
        for identifier in re.findall(r"getElementById\(['\"]([^'\"]+)['\"]\)", self.js):
            self.assertIn(identifier, known_ids)


if __name__ == '__main__':
    unittest.main()
