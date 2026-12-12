# SPDX-License-Identifier: AGPL-3.0-only
"""A simple URL import and name-based removal update the real local registry."""

from typer.testing import CliRunner

from prometheus import cli
from prometheus.database import Database
from prometheus.knowledge import KnowledgeService
from prometheus.knowledge_base.url import FetchedKnowledgePage


def test_url_add_and_name_remove_share_the_registry(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        cli,
        "fetch_public_page",
        lambda url, **_kwargs: FetchedKnowledgePage(
            url, ".html", b"<h1>Lesson</h1><p>Check each object's authorization.</p>"
        ),
    )

    def service(database, _ollama, app_config):
        return KnowledgeService(
            database,
            _ollama,
            embedding_model=app_config.models.embeddings.model,
            source_root=tmp_path / "knowledge" / "sources",
            vector_root=tmp_path / "knowledge" / "index" / "qdrant",
        )

    monkeypatch.setattr(cli, "_knowledge_service", service)
    database_path = tmp_path / "state.sqlite3"
    runner = CliRunner()
    added = runner.invoke(
        cli.app,
        [
            "knowledge",
            "add",
            "--url",
            "https://docs.example.test/lesson",
            "--confirm-use",
            "--no-index",
            "--database",
            str(database_path),
        ],
    )
    assert added.exit_code == 0, added.output
    with Database(database_path) as database:
        current = service(database, None, cli.load_app_config()).list_sources()
        assert len(current) == 1
        assert current[0].source_url == "https://docs.example.test/lesson"
        assert "unverified" in current[0].attribution

    removed = runner.invoke(
        cli.app,
        [
            "knowledge",
            "remove",
            "lesson",
            "--database",
            str(database_path),
        ],
    )
    assert removed.exit_code == 0, removed.output
    with Database(database_path) as database:
        registry = service(database, None, cli.load_app_config())
        assert not registry.list_sources()
        assert len(registry.list_sources(include_removed=True)) == 1
