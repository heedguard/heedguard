#!/usr/bin/env python3
"""Checks the built website: no scripts, nothing loaded from other hosts.

    python3 -I tools/sitecheck.py DIR

The page that shows how to install a security tool must not run or load
anything that somebody else can change. Every page needs the content security
policy below, before anything it governs; every file it loads must be in DIR,
and every link to a section must have one.
"""
import os
import re
import sys
from html.parser import HTMLParser
from urllib.parse import unquote, urlsplit

POLICY = ("default-src 'none'; style-src 'self'; img-src 'self'; "
          "base-uri 'none'; form-action 'none'")
SITE = "https://heedguard.com/"
# Links that load something, unlike rel="canonical".
LOADS = {"stylesheet", "icon", "preload", "prefetch", "preconnect", "dns-prefetch", "modulepreload", "manifest"}
FORBIDDEN = {"script", "iframe", "object", "embed", "form", "base", "style"}
CSS_LOADS = re.compile(r"@import|url\(|image-set\(", re.I)


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids, self.links, self.files, self.found = set(), [], [], []
        self.cards = []
        self.policy = False

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag in FORBIDDEN:
            self.found.append(f"<{tag}> is not allowed")
        self.found += [f"<{tag} {k}> is not allowed" for k in a if k.startswith("on") or k == "style"]
        if "id" in a:
            self.ids.add(a["id"])
        if tag == "meta" and a.get("http-equiv", "").lower() == "content-security-policy":
            self.policy = a.get("content") == POLICY
        elif tag == "meta" and "http-equiv" in a:
            self.found.append(f"<meta http-equiv={a['http-equiv']}> is not allowed")
        if tag == "meta" and a.get("property") == "og:image":
            self.cards.append(a.get("content", ""))
        loads = [a["src"]] if "src" in a else []
        loads += [s.split()[0] for s in a.get("srcset", "").split(",") if s.strip()]
        if tag == "link" and LOADS & set(a.get("rel", "").lower().split()):
            loads.append(a.get("href", ""))
        if loads and not self.policy:
            self.found.append(f"{loads[0]}: loaded before the policy, or without it")
        self.files += loads
        if tag == "a" and "href" in a:
            self.links.append(a["href"])


def local(root, page, url):
    """The file of a URL of this site, or None if it is not there."""
    path = unquote(urlsplit(url).path)
    base = root if path.startswith("/") else os.path.dirname(page)
    full = os.path.normpath(os.path.join(base, path.lstrip("/"))) if path else page
    if os.path.isdir(full):
        full = os.path.join(full, "index.html")
    inside = os.path.commonpath([os.path.abspath(root), os.path.abspath(full)]) == os.path.abspath(root)
    return full if inside and os.path.isfile(full) else None


def check(root):
    names = sorted(os.path.join(d, f) for d, _, fs in os.walk(root) for f in fs)
    found, pages = [], {}
    for name in names:
        with open(name, encoding="utf-8", errors="surrogateescape") as f:
            text = f.read()
        if name.endswith(".html"):
            pages[name] = page = Page()
            page.feed(text)
            page.close()
        elif name.endswith(".css") and CSS_LOADS.search(text):
            found.append(f"{name}: the style sheet loads something")
        elif name.endswith((".js", ".mjs", ".wasm")):
            found.append(f"{name}: scripts are not allowed")
    if os.path.join(root, "index.html") not in pages:
        found.append(f"{root}: no index.html")
    for name, page in pages.items():
        bad = list(page.found)
        if not page.policy:
            bad.append("the content security policy is missing or is another")
        for url in page.files:
            u = urlsplit(url)
            if u.scheme or u.netloc or not local(root, name, url):
                bad.append(f"{url}: loaded, but it is not a file of the site")
        for url in page.cards:
            if not url.startswith(SITE) or not local(root, name, url):
                bad.append(f"{url}: the link preview's image is not a file of the site")
        for url in page.links:
            u = urlsplit(url)
            if u.scheme or u.netloc:
                if u.scheme != "https":
                    bad.append(f"{url}: links to other sites are https")
                continue
            target = local(root, name, url)
            if not target:
                bad.append(f"{url}: broken link")
            elif u.fragment and target in pages and u.fragment not in pages[target].ids:
                bad.append(f"{url}: that page has no such section")
        found += [f"{name}: {b}" for b in bad]
    return found


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: tools/sitecheck.py DIR")
    problems = check(sys.argv[1])
    if problems:
        sys.exit("\n".join(problems))
