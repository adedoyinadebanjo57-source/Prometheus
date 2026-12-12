# SPDX-License-Identifier: AGPL-3.0-only
"""Local release data export, backup, restore, and confirmed run deletion."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import sqlite3
from pathlib import Path

from prometheus.database import Database


class ReleaseError(RuntimeError):
    pass


def _digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _run_directory(root: Path, program_id: str, run_id: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", program_id) or not re.fullmatch(r"[0-9a-f-]{36}", run_id):
        raise ReleaseError("run identity cannot be mapped safely to artifact storage")
    candidate = root / program_id / run_id
    if (root / program_id).is_symlink() or candidate.is_symlink() or not candidate.resolve().is_relative_to(root):
        raise ReleaseError("run artifact directory escapes the configured data root")
    return candidate


class ReleaseManager:
    def __init__(self, database: Database, data_root: str | Path) -> None:
        self.database = database
        self.data_root = Path(data_root).resolve()

    def inspect_run(self, run_id: str) -> dict[str, object]:
        with self.database.transaction() as connection:
            row = connection.execute(
                "SELECT run_id, program_id, scope_hash, status, started_at, finished_at, stop_reason "
                "FROM runs WHERE run_id=?",
                (run_id,),
            ).fetchone()
            if row is None:
                raise ReleaseError("assessment run was not found")
            summary = dict(row)
            for table in ("requests", "artifacts", "findings", "evidence", "mcp_tool_executions", "planner_steps"):
                summary[table] = connection.execute(
                    f"SELECT COUNT(*) FROM {table} WHERE run_id=?", (run_id,)
                ).fetchone()[0]
        return summary

    def _rows_for_run(self, run_id: str) -> dict[str, list[dict[str, object]]]:
        with self.database.transaction() as connection:
            tables = self._run_tables(connection)
            result: dict[str, list[dict[str, object]]] = {}
            for table, key in tables.items():
                result[table] = [
                    dict(row) for row in connection.execute(f"SELECT * FROM {table} WHERE {key}=?", (run_id,))
                ]
        return result

    @staticmethod
    def _run_tables(connection: sqlite3.Connection) -> dict[str, str]:
        result: dict[str, str] = {}
        for (table,) in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ):
            if not re.fullmatch(r"[a-z][a-z0-9_]*", table):
                raise ReleaseError("unexpected database table name")
            columns = {row[1] for row in connection.execute(f"PRAGMA table_info({table})")}
            if "run_id" in columns:
                result[table] = "run_id"
            elif table == "http_cache" and "artifact_run_id" in columns:
                result[table] = "artifact_run_id"
        return result

    def _verify_run_artifacts(self, rows: dict[str, list[dict[str, object]]], run_directory: Path) -> None:
        for table in ("artifacts", "artifact_variants"):
            for row in rows.get(table, []):
                relative = row["storage_path"]
                if not isinstance(relative, str):
                    raise ReleaseError("artifact has no storage path")
                path = (self.data_root / relative).resolve()
                if not path.is_relative_to(run_directory) or not path.is_file():
                    raise ReleaseError("artifact path is missing or escapes the data root")
                if _digest(path) != row["content_hash"]:
                    raise ReleaseError("artifact hash mismatch")

    def export_run(self, run_id: str, destination: str | Path) -> Path:
        summary = self.inspect_run(run_id)
        rows = self._rows_for_run(run_id)
        target = Path(destination).resolve()
        source = _run_directory(self.data_root, str(summary["program_id"]), run_id)
        self._verify_run_artifacts(rows, source)
        if target.exists() or target.is_relative_to(source):
            raise ReleaseError("export destination exists or overlaps the run data")
        if source.exists():
            self._file_hashes(source)
        target.mkdir(parents=True, exist_ok=False)
        try:
            (target / "records.json").write_text(
                json.dumps(rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
            )
            if source.exists():
                shutil.copytree(source, target / "artifacts" / str(summary["program_id"]) / run_id)
            files = self._file_hashes(target)
            (target / "manifest.json").write_text(
                json.dumps(
                    {
                        "format": "prometheus-run-export-v1",
                        "run_id": run_id,
                        "program_id": summary["program_id"],
                        "files": files,
                    },
                    sort_keys=True,
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
        except Exception:
            shutil.rmtree(target)
            raise
        return target

    def backup_all(self, destination: str | Path) -> Path:
        target = Path(destination).resolve()
        if target.exists() or target.is_relative_to(self.data_root):
            raise ReleaseError("backup destination exists or overlaps the data root")
        target.mkdir(parents=True, exist_ok=False)
        try:
            self.database.backup_to(target / "metadata.sqlite3")
            with sqlite3.connect((target / "metadata.sqlite3").as_uri() + "?mode=ro", uri=True) as connection:
                references = [
                    (row[0], row[1])
                    for table in ("artifacts", "artifact_variants")
                    for row in connection.execute(f"SELECT storage_path, content_hash FROM {table}")
                ]
            for relative, digest in references:
                path = (self.data_root / relative).resolve()
                if not path.is_relative_to(self.data_root) or not path.is_file() or _digest(path) != digest:
                    raise ReleaseError("backup source artifact is missing or has a hash mismatch")
            if self.data_root.exists():
                self._file_hashes(self.data_root)
                shutil.copytree(self.data_root, target / "artifacts")
            for relative, digest in references:
                if _digest(target / "artifacts" / relative) != digest:
                    raise ReleaseError("backup artifact hash mismatch after copy")
            (target / "manifest.json").write_text(
                json.dumps(
                    {
                        "format": "prometheus-database-backup-v1",
                        "files": self._file_hashes(target),
                    },
                    sort_keys=True,
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
        except Exception:
            shutil.rmtree(target)
            raise
        return target

    @staticmethod
    def _file_hashes(root: Path) -> dict[str, str]:
        hashes: dict[str, str] = {}
        for path in root.rglob("*"):
            if path.is_symlink():
                raise ReleaseError("backup contains a symbolic link")
            if path.is_file():
                hashes[path.relative_to(root).as_posix()] = _digest(path)
        return hashes

    @staticmethod
    def restore_all(bundle: str | Path, database_path: str | Path, data_root: str | Path) -> None:
        source = Path(bundle).resolve()
        database_target = Path(database_path).resolve()
        artifact_target = Path(data_root).resolve()
        if (
            database_target.exists()
            or artifact_target.exists()
            or database_target.is_relative_to(source)
            or artifact_target.is_relative_to(source)
            or database_target.is_relative_to(artifact_target)
            or artifact_target.is_relative_to(database_target)
        ):
            raise ReleaseError("restore destinations must not already exist")
        manifest = json.loads((source / "manifest.json").read_text(encoding="utf-8"))
        if manifest.get("format") not in {
            "prometheus-database-backup-v1",
            "recon-agent-database-backup-v1",  # Historical backup format, not a command alias.
        }:
            raise ReleaseError("unsupported backup format")
        expected = manifest.get("files")
        if not isinstance(expected, dict) or "metadata.sqlite3" not in expected:
            raise ReleaseError("backup manifest is incomplete")
        actual = ReleaseManager._file_hashes(source)
        actual.pop("manifest.json", None)
        if actual != expected:
            raise ReleaseError("backup file hash or inventory mismatch")
        with sqlite3.connect((source / "metadata.sqlite3").as_uri() + "?mode=ro", uri=True) as check:
            if check.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ReleaseError("backup database integrity check failed")
            if check.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise ReleaseError("backup database foreign-key check failed")
        database_target.parent.mkdir(parents=True, exist_ok=True)
        try:
            shutil.copy2(source / "metadata.sqlite3", database_target)
            if (source / "artifacts").exists():
                shutil.copytree(source / "artifacts", artifact_target)
        except Exception:
            database_target.unlink(missing_ok=True)
            if artifact_target.exists():
                shutil.rmtree(artifact_target)
            raise

    def delete_run(self, run_id: str, *, confirmed_run_id: str) -> None:
        if confirmed_run_id != run_id:
            raise ReleaseError("exact run ID confirmation is required for deletion")
        summary = self.inspect_run(run_id)
        if summary["status"] not in {"created", "stopped"}:
            raise ReleaseError("active or paused assessments cannot be deleted")
        with self.database.transaction() as connection:
            run_tables = tuple(table for table in self._run_tables(connection) if table not in {"runs", "http_cache"})
        run_path = _run_directory(self.data_root, str(summary["program_id"]), run_id)
        trash = self.data_root / ".delete_pending" / run_id
        if trash.exists():
            raise ReleaseError("a pending deletion for this run already exists")
        moved = False
        connection = self.database._connection
        with self.database._lock:
            try:
                connection.execute("PRAGMA foreign_keys=OFF")
                try:
                    with self.database.transaction() as db:
                        current = db.execute("SELECT status FROM runs WHERE run_id=?", (run_id,)).fetchone()
                        if current is None or current[0] not in {"created", "stopped"}:
                            raise ReleaseError("assessment is no longer eligible for deletion")
                        if run_path.exists():
                            trash.parent.mkdir(parents=True, exist_ok=True)
                            run_path.rename(trash)
                            moved = True
                        db.execute("DELETE FROM http_cache WHERE artifact_run_id=?", (run_id,))
                        for table in run_tables:
                            db.execute(f"DELETE FROM {table} WHERE run_id=?", (run_id,))
                        db.execute("DELETE FROM runs WHERE run_id=?", (run_id,))
                        if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                            raise ReleaseError("run deletion would break database references")
                finally:
                    connection.execute("PRAGMA foreign_keys=ON")
            except Exception:
                if moved:
                    trash.rename(run_path)
                raise
        if moved:
            shutil.rmtree(trash)
