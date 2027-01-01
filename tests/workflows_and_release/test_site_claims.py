"""Guard against reintroducing misleading public website claims (issue #93)."""

from __future__ import annotations

import re
import unittest
from html.parser import HTMLParser
from pathlib import Path

SITE_ROOT = Path(__file__).resolve().parents[2] / "docs" / "site"
INDEX = SITE_ROOT / "index.html"
GETTING_STARTED = SITE_ROOT / "getting-started" / "index.html"
SECURITY = SITE_ROOT / "security" / "index.html"
EXAMPLES = SITE_ROOT / "examples" / "index.html"
SITEMAP = SITE_ROOT / "sitemap.xml"

# Every page is read in full, so bound the size a single page may contribute.
MAX_PAGE_BYTES = 1024 * 1024

BANNED_PATTERNS = [
    re.compile(r"92\s*%\s*confidence", re.I),
    re.compile(r"stores\s+nothing", re.I),
    re.compile(r"<span class=\"badge\">Verified</span>"),
    re.compile(r"guarantees?\s+(?:that\s+)?(?:no|zero)\s+data", re.I),
    re.compile(r"\b(?:fully|100%)\s+(?:secure|private|accurate)\b", re.I),
]

# Honesty and verification-boundary qualifiers each claim-bearing page must keep.
# Getting-started is absent because it is instructional and makes no capability claim.
REQUIRED_QUALIFIERS = {
    INDEX: ("schema", "boundaries"),
    SECURITY: ("schema", "non-guarantee", "does not guarantee"),
    EXAMPLES: ("schema", "synthetic", "fixture"),
}

ANY_LINK = re.compile(r'href="([^"]+)"')
# Schemes and in-page targets that do not resolve to a file in this repository.
EXTERNAL_PREFIXES = ("http://", "https://", "mailto:", "tel:", "#", "//", "data:")


def _is_deployed(page: Path) -> bool:
    """Skip partials and drafts, which are not routes GitHub Pages serves."""

    relative = page.relative_to(SITE_ROOT)
    return not any(part.startswith(("_", ".")) for part in relative.parts)


def _pages() -> list[Path]:
    return sorted(page for page in SITE_ROOT.rglob("*.html") if _is_deployed(page))


def _read(page: Path) -> str:
    size = page.stat().st_size
    if size > MAX_PAGE_BYTES:
        raise AssertionError(f"{page} exceeds {MAX_PAGE_BYTES} bytes")
    return page.read_text(encoding="utf-8")


def _published_routes() -> set[str]:
    """Return the site-absolute routes GitHub Pages serves from ``index.html``."""

    routes = set()
    for page in _pages():
        if page.name != "index.html":
            continue
        relative = page.parent.relative_to(SITE_ROOT).as_posix()
        routes.add("/" if relative == "." else f"/{relative}/")
    return routes


def _internal_links(page: Path) -> list[str]:
    """Return every href on ``page`` that must resolve to a file in the repo."""

    links = []
    for href in ANY_LINK.findall(_read(page)):
        if href.startswith(EXTERNAL_PREFIXES):
            continue
        target = href.split("#", 1)[0].split("?", 1)[0]
        if target:
            links.append(target)
    return links


def _route_target(page: Path, href: str) -> Path:
    """Map an href to the file GitHub Pages would serve for it.

    Site-absolute hrefs resolve against the site root; relative ones resolve
    against the directory of the page that contains them.
    """

    base = SITE_ROOT if href.startswith("/") else page.parent
    resolved = (base / href.lstrip("/")).resolve()
    if href.endswith("/"):
        return resolved / "index.html"
    # An extensionless link without a trailing slash is deliberately not
    # treated as a directory route: GitHub Pages answers it with a 301 to the
    # slashed form rather than serving the page, so requiring the slash keeps
    # what this test verifies identical to what production serves.
    return resolved


class SiteClaimsTests(unittest.TestCase):
    def test_site_has_pages(self) -> None:
        self.assertIn(INDEX, _pages())
        self.assertIn(SECURITY, _pages())

    def test_sitemap_lists_security(self) -> None:
        text = SITEMAP.read_text(encoding="utf-8")
        self.assertIn("https://reviewsensei.dev/security/", text)

    def test_no_page_has_banned_claims(self) -> None:
        for page in _pages():
            text = _read(page)
            for pattern in BANNED_PATTERNS:
                with self.subTest(page=page.name, pattern=pattern.pattern):
                    self.assertIsNone(
                        pattern.search(text),
                        f"banned claim matched {pattern.pattern} in {page}",
                    )

    def test_internal_links_resolve_to_published_pages(self) -> None:
        """Covers site-absolute and page-relative hrefs, ignoring off-site ones."""

        for page in _pages():
            for href in _internal_links(page):
                target = _route_target(page, href)
                with self.subTest(page=page.name, href=href):
                    self.assertTrue(
                        target.exists(),
                        f"{page} links to {href}, which is not published",
                    )

    def test_link_check_covers_relative_hrefs(self) -> None:
        """Guard the extractor itself, so the link check cannot go blind."""

        self.assertEqual(
            _internal_links(SECURITY).count("../assets/site.css"),
            1,
            "relative asset links must be collected for existence checking",
        )
        self.assertNotIn(
            "https://github.com/malsabbagh/review-sensei",
            _internal_links(SECURITY),
        )

    def test_sitemap_and_published_pages_agree(self) -> None:
        sitemap = SITEMAP.read_text(encoding="utf-8")
        listed = set(
            re.findall(r"<loc>https://reviewsensei\.dev(/[^<]*)</loc>", sitemap)
        )
        self.assertEqual(listed, _published_routes())

    def test_index_links_security_page(self) -> None:
        self.assertIn("/security/", _read(INDEX))

    def test_pages_keep_honesty_qualifiers(self) -> None:
        for page, qualifiers in REQUIRED_QUALIFIERS.items():
            text = _read(page).lower()
            for qualifier in qualifiers:
                with self.subTest(page=page.name, qualifier=qualifier):
                    self.assertIn(qualifier, text)

    def test_security_explains_validation_layers(self) -> None:
        text = _read(SECURITY)
        for term in (
            "schema validation",
            "Approval eligibility",
            "does not persist raw prompts",
        ):
            self.assertIn(term, text)

    def test_security_links_canonical_docs(self) -> None:
        text = _read(SECURITY)
        self.assertIn("docs/data-handling.md", text)
        self.assertIn("SECURITY.md", text)

    def test_homepage_heading_levels_do_not_skip(self) -> None:
        class Headings(HTMLParser):
            def __init__(self) -> None:
                super().__init__()
                self.levels: list[int] = []

            def handle_starttag(
                self, tag: str, attrs: list[tuple[str, str | None]]
            ) -> None:
                if tag in {"h1", "h2", "h3", "h4", "h5", "h6"}:
                    self.levels.append(int(tag[1]))

        parser = Headings()
        parser.feed(_read(INDEX))
        self.assertTrue(parser.levels)
        self.assertEqual(parser.levels[0], 1)
        for prev, curr in zip(parser.levels, parser.levels[1:]):
            self.assertLessEqual(
                curr,
                prev + 1,
                f"skipped heading level in {INDEX}: h{prev} -> h{curr}",
            )

    def test_site_has_no_low_contrast_footer_colors(self) -> None:
        banned = ("#70756f", "#65718f")
        files = sorted(
            path
            for ext in ("*.html", "*.css")
            for path in SITE_ROOT.rglob(ext)
            if _is_deployed(path)
        )
        self.assertTrue(files)
        for path in files:
            text = _read(path).lower()
            for color in banned:
                with self.subTest(file=path.relative_to(SITE_ROOT), color=color):
                    self.assertNotIn(color, text)

    def test_homepage_has_noscript_cli_fallback(self) -> None:
        blocks = re.findall(r"<noscript>(.*?)</noscript>", _read(INDEX), re.DOTALL)
        self.assertTrue(
            any(
                "npx @reviewsensei/cli" in block
                and "/getting-started/#panel-cli" in block
                for block in blocks
            ),
            "homepage must expose a <noscript> Local CLI fallback linking to /getting-started/#panel-cli",
        )

    def test_getting_started_cli_panel_not_hardcoded_hidden(self) -> None:
        class PanelFinder(HTMLParser):
            def __init__(self) -> None:
                super().__init__()
                self.attrs: dict[str, str | None] | None = None

            def handle_starttag(
                self, tag: str, attrs: list[tuple[str, str | None]]
            ) -> None:
                mapping = dict(attrs)
                if mapping.get("id") == "panel-cli":
                    self.attrs = mapping

        parser = PanelFinder()
        parser.feed(_read(GETTING_STARTED))
        self.assertIsNotNone(parser.attrs, "#panel-cli not found")
        assert parser.attrs is not None
        self.assertNotIn("hidden", parser.attrs)


if __name__ == "__main__":
    unittest.main()
