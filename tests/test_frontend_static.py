"""Static security, CSP, and accessibility audit for vanilla frontend assets."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path

import pytest

_STATIC_DIR = Path(__file__).resolve().parent.parent / "app" / "static"

_UNSAFE_DOM_RE = re.compile(
    r"\b(?:innerHTML|outerHTML|insertAdjacentHTML|eval)\b|document\.write\s*\(|setAttribute\s*\(\s*['\"]style['\"]"
)
_INLINE_STYLE_ATTR_RE = re.compile(r"\sstyle\s*=", re.IGNORECASE)
_FORM_CONTROL_TAGS = {"input", "select", "textarea"}


class _FrontendHTMLAuditor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.html_lang: str | None = None
        self.h1_count = 0
        self.skip_link_found = False
        self.landmarks: set[str] = set()
        self.inline_scripts = 0
        self.inline_styles = 0
        self.style_attrs = 0
        self.label_fors: set[str] = set()
        self.controls: list[dict[str, str]] = []
        self.svgs: list[dict[str, str]] = []
        self.asset_refs: list[str] = []
        self._in_label = False
        self._current_script_has_src = True
        self._in_script = False
        self._in_style = False

    def _record_asset_or_link(self, tag: str, attr_map: dict[str, str]) -> None:
        if tag == "script":
            self._in_script = True
            src = attr_map.get("src", "")
            self._current_script_has_src = bool(src)
            if src:
                self.asset_refs.append(src)
        elif tag == "style":
            self._in_style = True
            self.inline_styles += 1
        elif tag == "link":
            rel = attr_map.get("rel", "")
            href = attr_map.get("href", "")
            if rel in {"stylesheet", "icon"} and href:
                self.asset_refs.append(href)

    def _record_control_or_svg(self, tag: str, attr_map: dict[str, str]) -> None:
        if tag == "label":
            self._in_label = True
            if "for" in attr_map:
                self.label_fors.add(attr_map["for"])
        elif tag in _FORM_CONTROL_TAGS:
            self.controls.append(
                {
                    "tag": tag,
                    "id": attr_map.get("id", ""),
                    "aria_label": attr_map.get("aria-label", ""),
                    "aria_labelledby": attr_map.get("aria-labelledby", ""),
                    "wrapped_in_label": "yes" if self._in_label else "no",
                }
            )
        elif tag == "svg":
            self.svgs.append(
                {
                    "aria_hidden": attr_map.get("aria-hidden", ""),
                    "aria_label": attr_map.get("aria-label", ""),
                    "aria_labelledby": attr_map.get("aria-labelledby", ""),
                }
            )

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if "style" in attr_map:
            self.style_attrs += 1

        if tag == "html":
            self.html_lang = attr_map.get("lang")
        elif tag == "h1":
            self.h1_count += 1
        elif tag in {"header", "nav", "main", "footer"}:
            self.landmarks.add(tag)
        elif (
            tag == "a"
            and attr_map.get("href", "").startswith("#")
            and "skip" in attr_map.get("class", "").lower()
        ):
            self.skip_link_found = True
        elif tag in {"script", "style", "link"}:
            self._record_asset_or_link(tag, attr_map)
        else:
            self._record_control_or_svg(tag, attr_map)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False
        elif tag == "style":
            self._in_style = False
        elif tag == "label":
            self._in_label = False

    def handle_data(self, data: str) -> None:
        if self._in_script and not self._current_script_has_src and data.strip():
            self.inline_scripts += 1


def _require_frontend() -> Path:
    index_path = _STATIC_DIR / "index.html"
    if not index_path.exists():
        pytest.skip("Frontend assets not built yet (Phase 4).")
    return index_path


def test_frontend_html_csp_landmarks_and_a11y() -> None:
    index_path = _require_frontend()
    html_text = index_path.read_text(encoding="utf-8")
    auditor = _FrontendHTMLAuditor()
    auditor.feed(html_text)

    assert auditor.html_lang
    assert auditor.h1_count == 1
    assert auditor.skip_link_found is True
    assert {"header", "nav", "main", "footer"}.issubset(auditor.landmarks)
    assert auditor.inline_scripts == 0
    assert auditor.inline_styles == 0
    assert auditor.style_attrs == 0
    assert not _INLINE_STYLE_ATTR_RE.search(html_text)

    for ctrl in auditor.controls:
        has_label = bool(
            ctrl["aria_label"]
            or ctrl["aria_labelledby"]
            or ctrl["wrapped_in_label"] == "yes"
            or (ctrl["id"] and ctrl["id"] in auditor.label_fors)
        )
        assert has_label, f"Unlabeled form control: {ctrl}"

    for svg in auditor.svgs:
        assert (
            svg["aria_hidden"] == "true" or bool(svg["aria_label"]) or bool(svg["aria_labelledby"])
        ), f"Unlabeled decorative/informative SVG: {svg}"

    for ref in auditor.asset_refs:
        rel_path = ref.lstrip("/")
        assert (_STATIC_DIR / rel_path).exists(), f"Missing referenced asset: {ref}"


def test_frontend_js_has_no_unsafe_dom_sinks() -> None:
    _require_frontend()
    js_files = list((_STATIC_DIR / "js").glob("*.js"))
    assert js_files, "Expected modular JS files under app/static/js"
    for js_file in js_files:
        text = js_file.read_text(encoding="utf-8")
        match = _UNSAFE_DOM_RE.search(text)
        assert match is None, f"Unsafe DOM API '{match.group(0)}' found in {js_file.name}"


def test_frontend_defaults_use_ai_to_true() -> None:
    index_path = _require_frontend()
    html_text = index_path.read_text(encoding="utf-8")
    assert 'id="use-ai-switch"' in html_text
    assert 'role="switch" aria-checked="true"' in html_text

    main_js = (_STATIC_DIR / "js" / "main.js").read_text(encoding="utf-8")
    assert "useAi: true" in main_js
    assert "use_ai: state.useAi" in main_js


def test_favicon_exists_valid_xml_under_limit_and_linked() -> None:
    index_path = _require_frontend()
    favicon_path = _STATIC_DIR / "favicon.svg"
    assert favicon_path.is_file()
    raw = favicon_path.read_bytes()
    assert len(raw) < 5120

    root = ET.fromstring(raw.decode("utf-8"))  # noqa: S314 - parsing static repo favicon.svg
    assert root.tag.endswith("svg")

    html_text = index_path.read_text(encoding="utf-8")
    assert 'href="/favicon.svg"' in html_text
    assert 'type="image/svg+xml"' in html_text


def test_css_has_no_keyframes_or_animations_and_static_files_under_60kb() -> None:
    _require_frontend()
    css_files = list((_STATIC_DIR / "css").glob("*.css"))
    assert css_files
    for css_file in css_files:
        text = css_file.read_text(encoding="utf-8")
        assert "@keyframes" not in text, f"@keyframes found in {css_file.name}"
        assert not re.search(r"\banimation\s*:", text), f"animation: found in {css_file.name}"

    for asset in _STATIC_DIR.rglob("*"):
        if asset.is_file():
            assert asset.stat().st_size <= 60 * 1024, f"{asset.name} exceeds 60 KB"


def test_github_pages_root_entrypoint_mirrors_static_index() -> None:
    repo_root = _STATIC_DIR.parent.parent
    root_index = repo_root / "index.html"
    assert root_index.is_file(), "Root index.html is required for GitHub Pages"

    static_html = _require_frontend().read_text(encoding="utf-8")
    root_html = root_index.read_text(encoding="utf-8")

    auditor = _FrontendHTMLAuditor()
    auditor.feed(root_html)
    assert auditor.asset_refs
    for ref in auditor.asset_refs:
        assert ref.startswith("./app/static/"), f"Expected relative asset path, got: {ref}"
        assert (repo_root / ref.removeprefix("./")).is_file(), f"Missing asset: {ref}"

    normalized = root_html.replace('href="./app/static/', 'href="/').replace(
        'src="./app/static/', 'src="/'
    )
    assert normalized == static_html
