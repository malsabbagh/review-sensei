#!/usr/bin/env python3
"""Generate static provider and release pages from the site manifest."""

from __future__ import annotations

import argparse
import html
import importlib.util
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = ROOT / "docs" / "site" / "data" / "site-manifest.json"
SITE_ROOT = ROOT / "docs" / "site"
PROVIDERS_PAGE = SITE_ROOT / "providers" / "index.html"
RELEASES_PAGE = SITE_ROOT / "releases" / "index.html"

REPOSITORY = "https://github.com/malsabbagh/review-sensei"


def _load_manifest(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("site manifest must be a JSON object")
    return value


def _site_styles() -> str:
    return """
:root{
  --ink:#090a0c;--paper:#f2efe7;--muted:#8f928f;--line:#262a2f;
  --red:#e15a42;--red-soft:#f07a63;--jade:#55b89b;--jade-bright:#74cdb1;
  --amber:#d9a24d;--radius:18px;--shadow:0 24px 70px rgba(0,0,0,.34);
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{
  margin:0;color:var(--paper);
  background:linear-gradient(180deg,#08090b 0%,#0a0b0e 48%,#090a0c 100%);
  font-family:Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;
  letter-spacing:-.01em;
}
body:before{
  content:"";position:fixed;inset:0;z-index:-3;pointer-events:none;
  background-image:linear-gradient(rgba(255,255,255,.018) 1px,transparent 1px),
    linear-gradient(90deg,rgba(255,255,255,.018) 1px,transparent 1px);
  background-size:64px 64px;
  mask-image:linear-gradient(to bottom,rgba(0,0,0,.45),transparent 86%);
}
body:after{
  content:"";position:fixed;left:0;top:0;bottom:0;width:3px;z-index:80;
  background:linear-gradient(180deg,var(--red),rgba(225,90,66,.15),transparent 85%);
}
a{color:inherit;text-decoration:none}
.container{width:min(1180px,calc(100% - 36px));margin-inline:auto}
.skip-link{
  position:absolute;left:-9999px;top:0;z-index:100;padding:10px 16px;
  background:var(--red);color:#0b0c0e;font-weight:700;border-radius:0 0 8px 0;
}
.skip-link:focus{left:0}
.nav{
  position:sticky;top:0;z-index:50;backdrop-filter:blur(16px);
  background:rgba(9,10,12,.82);border-bottom:1px solid rgba(255,255,255,.055);
}
.nav-inner{display:flex;align-items:center;justify-content:space-between;height:72px}
.brand{display:flex;align-items:center;gap:12px;font-weight:760;letter-spacing:-.03em}
.dev{color:var(--red)}
.nav-links{display:flex;align-items:center;gap:26px;color:#a5aaa7;font-size:14px}
.nav-links a:hover{color:#fff}
.nav-links a[aria-current="page"]{color:#fff;font-weight:700}
.section{padding:72px 0 92px}
.section-head{max-width:760px;margin-bottom:36px}
.kicker{
  color:var(--red-soft);font-size:12px;text-transform:uppercase;
  letter-spacing:.18em;font-weight:850;
}
h1{font-size:clamp(40px,5vw,64px);line-height:1.02;letter-spacing:-.05em;margin:12px 0 14px}
h2{font-size:clamp(28px,3vw,40px);line-height:1.08;letter-spacing:-.04em;margin:0 0 12px}
.section-head p,.lede{color:#969b96;font-size:17px;line-height:1.7;margin:0}
.grid{display:grid;gap:14px}
.provider-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
.card{
  padding:22px;border-radius:16px;background:#0f1114;border:1px solid #24292f;
}
.card h3{margin:0 0 8px;font-size:18px;letter-spacing:-.02em}
.card p,.card li,.card dd{color:#858a85;line-height:1.65;font-size:14px}
.meta-list{margin:14px 0 0;padding:0;list-style:none;display:grid;gap:8px}
.meta-list li{display:grid;grid-template-columns:140px 1fr;gap:10px}
.meta-list strong{color:#dedbd2;font-size:12px;text-transform:uppercase;letter-spacing:.08em}
.label-row{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0 0}
.label{
  font-size:10px;padding:4px 8px;border-radius:999px;border:1px solid #2b2f35;
  background:#13161a;color:#b4b0a6;
}
.label.positive{color:var(--jade-bright);border-color:rgba(85,184,155,.22);background:rgba(85,184,155,.05)}
.label.warn{color:#efc56f;border-color:rgba(217,162,77,.22);background:rgba(217,162,77,.05)}
.label.muted{color:#ee7589;border-color:rgba(223,95,115,.22);background:rgba(223,95,115,.05)}
.evidence{margin-top:14px}
.evidence code,.path-chip{
  font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  font-size:11px;color:#b7bbb6;
}
.path-chip{display:inline-block;padding:4px 7px;border-radius:7px;background:#07090b;border:1px solid #252a30;margin:4px 6px 0 0}
.release-panel{
  padding:28px;border-radius:18px;border:1px solid #272c32;background:#0d0f12;
  box-shadow:0 22px 60px rgba(0,0,0,.22);max-width:860px;
}
.release-panel dl{display:grid;grid-template-columns:180px 1fr;gap:10px 16px;margin:0}
.release-panel dt{color:#dedbd2;font-size:12px;text-transform:uppercase;letter-spacing:.08em}
.release-panel dd{margin:0;color:#a6aba7;font-size:14px;line-height:1.6}
.support{margin:0 0 36px;color:#b4b8b4}
.support p{max-width:78ch;line-height:1.55}
.support a{text-decoration:underline;text-underline-offset:.15em;color:var(--jade-bright)}
.snapshots dt{color:#dedbd2;font-weight:650;margin-top:10px}
.snapshots dd{margin:4px 0;overflow-wrap:anywhere}
.matrix-scroll{max-width:100%;overflow-x:auto;margin:20px 0}
.support table{border-collapse:collapse;width:100%;text-align:left}
.support caption{text-align:left;color:#dedbd2;font-weight:650;padding:4px 0 10px}
.support th,.support td{border-bottom:1px solid #383d42;vertical-align:top;padding:9px 12px}
.support code{overflow-wrap:anywhere}
.card[id]{scroll-margin-top:90px}
.footer{border-top:1px solid #24282d;padding:28px 0 40px;color:#8a8f89;font-size:12px}
.footer-inner{display:flex;justify-content:space-between;gap:20px;align-items:center;flex-wrap:wrap}
.footer-links{display:flex;gap:18px;flex-wrap:wrap}
.nav-links a:focus-visible,.footer-links a:focus-visible,.matrix-scroll:focus-visible{outline:2px solid var(--red-soft);outline-offset:2px;border-radius:4px}
@media (max-width:980px){.provider-grid{grid-template-columns:1fr}}
@media (max-width:640px){
  .container{width:min(100% - 24px,1180px)}
  .nav-inner{flex-wrap:wrap;gap:4px 12px;min-height:72px;height:auto;padding-block:8px}
  .nav-links{flex-wrap:wrap;gap:6px 14px}
  .provider-grid,.meta-list li,.release-panel dl{grid-template-columns:minmax(0,1fr)}
  .card,.release-panel{overflow-wrap:anywhere}
  .path-chip{max-width:100%}
}
"""


def _page_shell(
    *,
    title: str,
    description: str,
    canonical_path: str,
    current_nav: str,
    body: str,
) -> str:
    nav_items = [
        ("home", "/", "Home"),
        ("providers", "/providers/", "Providers"),
        ("releases", "/releases/", "Releases"),
    ]
    nav_links = []
    for key, href, label in nav_items:
        current = ' aria-current="page"' if key == current_nav else ""
        nav_links.append(f'<a href="{href}"{current}>{label}</a>')
    nav_html = "\n      ".join(nav_links)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<meta name="theme-color" content="#070913" />
<link rel="icon" type="image/svg+xml" href="/assets/favicon.svg" />
<link rel="canonical" href="https://reviewsensei.dev{canonical_path}" />
<title>{html.escape(title)}</title>
<meta name="description" content="{html.escape(description)}" />
<style>{_site_styles()}</style>
</head>
<body>
<a class="skip-link" href="#main">Skip to content</a>
<header class="nav">
  <div class="container nav-inner">
    <a class="brand" href="/" aria-label="ReviewSensei.dev home">
      <span>ReviewSensei<span class="dev">.dev</span></span>
    </a>
    <nav class="nav-links" aria-label="Primary">
      {nav_html}
    </nav>
  </div>
</header>
<main id="main">
{body}
</main>
<footer class="footer">
  <div class="container footer-inner">
    <div class="brand" style="font-size:13px"><span>ReviewSensei<span class="dev">.dev</span></span></div>
    <div class="footer-links">
      <a href="https://github.com/malsabbagh/review-sensei">GitHub</a>
      <a href="https://github.com/malsabbagh/review-sensei/blob/main/docs/site/MAINTAINERS.md">Site maintainers</a>
      <a href="https://github.com/malsabbagh/review-sensei/blob/main/docs/installation.md">Docs</a>
    </div>
  </div>
</footer>
</body>
</html>
"""


def _source_link(commit: str, path: str, label: str) -> str:
    return f'<a href="{REPOSITORY}/blob/{html.escape(commit)}/{html.escape(path)}">{html.escape(label)}</a>'


def _evidence_summary(manifest: dict[str, Any]) -> str:
    """A role's evidence columns are independent. Null means not verified."""
    snap = manifest["support_snapshot"]
    wheel, workflow = snap["wheel"], snap["workflow"]
    rows = []
    for route in manifest["providers"]:
        name = html.escape(f"{route['title']} · {route['role']}")
        src = route["source_path"]
        source = (
            _source_link(snap["source_commit"], src, "Implemented")
            if src
            else "Unverified"
        )
        installed = {True: "Present", False: "Absent", None: "Unverified"}[
            route["wheel_contains_route"]
        ]
        hosted = {
            "eligible": "Eligible",
            "not-routed": "No route",
            "unverified": "Unverified",
        }[route["hosted_route"]]
        deployment = route.get("deployment")
        deployed = "Unverified"
        if deployment is not None:
            run = deployment["run_id"]
            attempt = deployment["run_attempt"]
            deployed = f'<a href="{REPOSITORY}/actions/runs/{run}/attempts/{attempt}">Run {run}, attempt {attempt}</a>'
        obs = route["qualification"]
        if obs is None:
            observed = "Unverified"
        else:
            link = f"{REPOSITORY}/actions/runs/{obs['run_id']}/attempts/{obs['run_attempt']}"
            observed = f'<a href="{link}">Observed run {obs["run_id"]}, attempt {obs["run_attempt"]}</a><br>Configuration SHA-256: <code>{html.escape(obs["config_sha256"])}</code>'
        rows.append(
            f'<tr><th scope="row"><a href="/providers/#{html.escape(route["id"])}">{name}</a></th><td>{source}</td><td>{installed}</td><td>{hosted}</td><td>{deployed}</td><td>{observed}</td></tr>'
        )
    wheel_evidence = "Unverified"
    if wheel is not None:
        version = html.escape(wheel["version"])
        wheel_evidence = (
            f'<a href="https://pypi.org/project/review-sensei/{version}/#files">'
            f"{html.escape(wheel['filename'])}</a><br>SHA-256: <code>{html.escape(wheel['sha256'])}</code>. "
            "Presence means adapter code in this wheel, not a live model test."
        )
    workflow_evidence = "Unverified"
    if workflow is not None:
        sha = workflow["commit"]
        tag_object = html.escape(workflow["tag_object"])
        tag_url = f"https://api.github.com/repos/malsabbagh/review-sensei/git/tags/{tag_object}"
        workflow_evidence = (
            f'<a href="{tag_url}">Signed {html.escape(workflow["tag"])} tag object</a> '
            f"<code>{tag_object}</code> at {_source_link(sha, workflow['path'], sha)}. "
            "This snapshot does not follow later tag moves."
        )
    return f"""<section class="support">
  <h2>Evidence by role</h2>
  <p>Access to a review model does not enable decisions. Each column answers a different question; eligibility does not mean a model ran successfully. First-available release and deployment history are not established here.</p>
  <dl class="snapshots"><dt>Source inspected</dt><dd><a href="{REPOSITORY}/tree/{html.escape(snap["source_commit"])}"><code>{html.escape(snap["source_commit"])}</code></a></dd>
    <dt>Published wheel inspected</dt><dd>{wheel_evidence}</dd>
    <dt>Signed workflow inspected</dt><dd>{workflow_evidence}</dd>
  </dl>
  <div class="matrix-scroll" role="region" aria-labelledby="role-evidence-caption" tabindex="0"><table>
    <caption id="role-evidence-caption">Support evidence at these exact cutoffs</caption>
    <thead><tr><th scope="col">Provider · role</th><th scope="col">Source</th><th scope="col">Published wheel</th><th scope="col">Signed workflow</th><th scope="col">Observed installation</th><th scope="col">Observed hosted qualification</th></tr></thead>
    <tbody>{"".join(rows)}</tbody></table></div>
  <p>Unverified means that column lacks matching evidence, not that the provider failed. An installation needs an observed installed run; qualification also needs checked quality evidence for that exact role. Transport success, a CLI call, or an overall PR approval is not enough.</p>
</section>"""


def render_providers_page(manifest: dict[str, Any]) -> str:
    cards = []
    for entry in manifest["providers"]:
        fields = {
            "Adapter": entry["adapter"],
            "Profile": entry["profile"] or "No named preset",
            "Model/example": entry["model"],
            "Destination": entry["destination"],
            "Credential name": entry["credential_ref"] or "None",
            "Selection": entry["selection"],
        }
        details = "".join(
            f"<li><strong>{key}</strong><span>{html.escape(value)}</span></li>"
            for key, value in fields.items()
        )
        cards.append(
            f'<article class="card" id="{html.escape(entry["id"])}"><h3>{html.escape(entry["title"])} · {html.escape(entry["role"])}</h3><ul class="meta-list">{details}</ul><p>{html.escape(entry["limitation"])}</p></article>'
        )
    body = f"""
<section class="section">
  <div class="container">
    <div class="section-head"><div class="kicker">Providers</div>
      <h1>Release-aware provider support</h1>
      <p class="lede">Find the primary reviewer or optional decision route you intend to use. Selection describes the fresh-install default, not your repository’s configuration.</p></div>
    {_evidence_summary(manifest)}
    <h2>Configuration and limits</h2><div class="grid provider-grid">{"".join(cards)}</div>
  </div>
</section>"""
    return _page_shell(
        title="ReviewSensei providers",
        description="Primary and decision routes: configuration, published distribution, signed workflow and observed qualification.",
        canonical_path="/providers/",
        current_nav="providers",
        body=body,
    )


def render_releases_page(manifest: dict[str, Any]) -> str:
    release = manifest["release_facts"]
    workflow_rows = []
    for reference in release["workflow_references"]:
        ref = reference.get("ref")
        ref_text = f"@{ref}" if isinstance(ref, str) else ""
        notes = reference.get("notes")
        note_html = (
            f"<div style='margin-top:4px;color:#777d78'>{html.escape(notes)}</div>"
            if isinstance(notes, str)
            else ""
        )
        workflow_rows.append(
            "<li>"
            f"<strong>{html.escape(reference['name'])}</strong>"
            f"<span><code class='path-chip'>{html.escape(reference['path'])}</code>"
            f"{html.escape(ref_text)}{note_html}</span>"
            "</li>"
        )
    platform_packages = release.get("npm_platform_packages", ())
    platform_html = ", ".join(html.escape(name) for name in platform_packages)
    docs = release.get("documentation", ())
    docs_html = "".join(
        f'<code class="path-chip">{html.escape(path)}</code>' for path in docs
    )
    compatibility_manifest = release.get("compatibility_manifest")
    compatibility_row = ""
    if isinstance(compatibility_manifest, str) and compatibility_manifest:
        compatibility_row = (
            "<dt>Compatibility manifest</dt>"
            f'<dd><code class="path-chip">{html.escape(compatibility_manifest)}</code></dd>'
        )
    body = f"""
<section class="section">
  <div class="container">
    <div class="section-head">
      <div class="kicker">Release facts</div>
      <h1>Version {html.escape(release["version"])}</h1>
      <p class="lede">Manifest release facts stay aligned with pyproject.toml and the npm launcher package. Last updated {html.escape(manifest["last_updated"])}.</p>
    </div>
    {_evidence_summary(manifest)}
    <div class="release-panel">
      <dl>
        <dt>Version</dt><dd>{html.escape(release["version"])}</dd>
        <dt>Tag</dt><dd>{html.escape(release["tag"])}</dd>
        <dt>Python package</dt><dd>{html.escape(release["python_package"])}</dd>
        <dt>npm launcher</dt><dd>{html.escape(release["npm_launcher"])}</dd>
        <dt>Platform packages</dt><dd>{platform_html}</dd>
        {compatibility_row}
      </dl>
      <h2 style="margin-top:28px">Workflow references</h2>
      <ul class="meta-list">{"".join(workflow_rows)}</ul>
      <h2 style="margin-top:28px">Documentation</h2>
      <div>{docs_html}</div>
    </div>
  </div>
</section>"""
    return _page_shell(
        title="ReviewSensei releases",
        description=(
            f"Release-aware facts for ReviewSensei {release['version']} packages, "
            "workflows, and compatibility manifest references."
        ),
        canonical_path="/releases/",
        current_nav="releases",
        body=body,
    )


def build_site_pages(
    *,
    manifest_path: Path = DEFAULT_MANIFEST,
    providers_output: Path = PROVIDERS_PAGE,
    releases_output: Path = RELEASES_PAGE,
) -> tuple[Path, Path]:
    manifest = _load_manifest(manifest_path)
    providers_output.parent.mkdir(parents=True, exist_ok=True)
    releases_output.parent.mkdir(parents=True, exist_ok=True)
    providers_output.write_text(
        render_providers_page(manifest), encoding="utf-8", newline="\n"
    )
    releases_output.write_text(
        render_releases_page(manifest), encoding="utf-8", newline="\n"
    )
    return providers_output, releases_output


def _validate_manifest(manifest: dict[str, Any], *, root: Path) -> None:
    script = Path(__file__).resolve().parent / "validate_site_manifest.py"
    spec = importlib.util.spec_from_file_location("validate_site_manifest", script)
    if spec is None or spec.loader is None:
        raise ValueError(f"cannot load manifest validator from {script}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.validate_site_manifest(manifest, root=root)


def check_site_pages(
    *,
    manifest_path: Path = DEFAULT_MANIFEST,
    providers_output: Path = PROVIDERS_PAGE,
    releases_output: Path = RELEASES_PAGE,
    root: Path = ROOT,
) -> None:
    manifest = _load_manifest(manifest_path)
    _validate_manifest(manifest, root=root)
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        generated_providers = directory / "providers" / "index.html"
        generated_releases = directory / "releases" / "index.html"
        build_site_pages(
            manifest_path=manifest_path,
            providers_output=generated_providers,
            releases_output=generated_releases,
        )
        for committed, generated in (
            (providers_output, generated_providers),
            (releases_output, generated_releases),
        ):
            if not committed.is_file():
                raise ValueError(f"committed site page is missing: {committed}")
            if committed.read_text(encoding="utf-8") != generated.read_text(
                encoding="utf-8"
            ):
                raise ValueError(f"committed site page is stale: {committed}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--providers-output", type=Path, default=PROVIDERS_PAGE)
    parser.add_argument("--releases-output", type=Path, default=RELEASES_PAGE)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify committed pages match the manifest without writing files",
    )
    args = parser.parse_args(argv)
    try:
        if args.check:
            check_site_pages(
                manifest_path=args.manifest,
                providers_output=args.providers_output,
                releases_output=args.releases_output,
            )
            print("site pages are up to date")
            return 0
        providers, releases = build_site_pages(
            manifest_path=args.manifest,
            providers_output=args.providers_output,
            releases_output=args.releases_output,
        )
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        print(f"site page generation failed: {exc}", file=sys.stderr)
        return 1
    print(f"generated {providers}")
    print(f"generated {releases}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
