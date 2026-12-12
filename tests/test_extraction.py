# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from prometheus.extraction import extract_html, extract_javascript


def test_html_extraction_finds_links_scripts_and_form_parameters() -> None:
    html = """<!doctype html>
<a href="/docs?page=2">docs</a>
<script src="/static/app.js"></script>
<form action="/lookup?region=us" method="get">
  <input name="account_id"><input name="q">
</form>
<form action="/submit" method="post"><textarea name="comment"></textarea></form>
"""

    extracted = extract_html("https://app.example.test/index.html", html)

    assert {resource.url for resource in extracted.resources} == {
        "https://app.example.test/docs?page=2",
        "https://app.example.test/static/app.js",
    }
    form_endpoints = [endpoint for endpoint in extracted.endpoints if endpoint.discovery_method == "form"]
    assert [(endpoint.method, endpoint.parameter_names) for endpoint in form_endpoints] == [
        ("GET", ("region", "account_id", "q")),
        ("POST", ("comment",)),
    ]
    assert all(endpoint.source_line is not None for endpoint in form_endpoints)


def test_html_css_is_optional_and_out_of_scope_candidates_are_preserved() -> None:
    html = '<link rel="stylesheet" href="/styles/main.css"><a href="https://outside.example.test/x">x</a>'
    extracted_without_css = extract_html("https://app.example.test/", html)
    extracted_with_css = extract_html("https://app.example.test/", html, include_css=True)

    assert [item.url for item in extracted_without_css.resources] == ["https://outside.example.test/x"]
    assert [item.url for item in extracted_with_css.resources] == [
        "https://app.example.test/styles/main.css",
        "https://outside.example.test/x",
    ]
    assert any("outside.example.test" in endpoint.url for endpoint in extracted_with_css.endpoints)


def test_javascript_endpoint_and_source_map_extraction_is_read_only() -> None:
    source = """const item = await fetch('/api/v1/items?id=7');
const route = '/graphql';
//# sourceMappingURL=app.js.map
"""

    extracted = extract_javascript("https://app.example.test/assets/app.js", source)

    assert len(extracted.resources) == 1
    assert extracted.resources[0].url == "https://app.example.test/assets/app.js.map"
    endpoints = {endpoint.path: endpoint for endpoint in extracted.endpoints}
    assert endpoints["/api/v1/items"].method == "GET"
    assert endpoints["/api/v1/items"].parameter_names == ("id",)
    assert endpoints["/graphql"].method is None
    assert all(endpoint.source_line for endpoint in endpoints.values())
