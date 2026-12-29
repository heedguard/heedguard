import importlib.util
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("sitecheck", os.path.join(HERE, "..", "sitecheck.py"))
sitecheck = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sitecheck)

POLICY = f'<meta http-equiv="Content-Security-Policy" content="{sitecheck.POLICY}">'


class SiteCheck(unittest.TestCase):
    def check(self, body, head=POLICY, css="p { color: red }"):
        with tempfile.TemporaryDirectory() as d:
            for name, text in (("index.html", f"<head>{head}</head><body>{body}"), ("a.css", css), ("a.png", "")):
                with open(os.path.join(d, name), "w") as f:
                    f.write(text)
            return sitecheck.check(d)

    def test_a_page_with_its_own_files_passes(self):
        self.assertEqual(self.check(
            '<img src="/a.png"><h2 id="x"></h2><a href="#x"></a><a href="/#x"></a><a href="https://example.com"></a>',
            head=POLICY + '<link rel="stylesheet" href="/a.css"><link rel="canonical" href="https://example.com/">'), [])

    def test_what_is_rejected(self):
        for body in ("<script></script>", '<script src="/a.js"></script>', '<img src="/a.png" onerror="x()">',
                     '<p style="color:red">', "<iframe></iframe>", "<form></form>", "<style></style>",
                     '<img src="https://example.com/a.png">', '<img src="//example.com/a.png">',
                     '<img src="data:image/png;base64,AA">', '<img src="/gone.png">', '<img src="/../a.png">',
                     '<source srcset="/a.png 1x, https://example.com/b.png 2x">',
                     '<link rel="preconnect" href="https://example.com">', '<meta http-equiv="refresh" content="0">',
                     '<a href="/gone/"></a>', '<a href="#gone"></a>', '<a href="http://example.com"></a>',
                     '<a href="javascript:x()"></a>'):
            with self.subTest(body):
                self.assertTrue(self.check(body))

    def test_the_policy_is_required_exact_and_first(self):
        self.assertTrue(self.check("", head=""))
        self.assertTrue(self.check("", head=POLICY.replace("'none'; style", "*; style")))
        self.assertTrue(self.check("", head='<link rel="stylesheet" href="/a.css">' + POLICY))

    def test_the_image_of_a_link_preview(self):
        card = '<meta property="og:image" content="%s">'
        self.assertEqual(self.check("", head=POLICY + card % (sitecheck.SITE + "a.png")), [])
        for url in (sitecheck.SITE + "gone.png", "https://example.com/a.png", "/a.png"):
            with self.subTest(url):
                self.assertTrue(self.check("", head=POLICY + card % url))

    def test_a_style_sheet_that_loads_something(self):
        for css in ('@import "b.css";', "p { background: url(https://example.com/a.png) }"):
            with self.subTest(css):
                self.assertTrue(self.check("", css=css))

    def test_an_empty_folder(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertTrue(sitecheck.check(d))


if __name__ == "__main__":
    unittest.main()
