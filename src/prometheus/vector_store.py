# SPDX-License-Identifier: AGPL-3.0-only
"""Minimal local Qdrant adapter used by the knowledge service."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class VectorSearchHit:
    chunk_id: str
    score: float


class QdrantVectorStore:
    """Qdrant local mode; no Qdrant server, cloud URL, or network is used."""

    def __init__(self, path: str | Path) -> None:
        try:
            from qdrant_client import QdrantClient, models
        except ImportError as exc:
            raise RuntimeError("RAG requires the optional dependencies: pip install -e '.[rag]'") from exc
        self._models = models
        if str(path) == ":memory:":
            self._client = QdrantClient(":memory:")
        else:
            local_path = Path(path)
            local_path.mkdir(parents=True, exist_ok=True)
            self._client = QdrantClient(path=str(local_path))
        self._closed = False

    def collection_exists(self, name: str) -> bool:
        return self._client.collection_exists(name)

    def create_collection(self, name: str, dimensions: int) -> None:
        if dimensions <= 0:
            raise ValueError("vector dimensions must be positive")
        self._client.create_collection(
            collection_name=name,
            vectors_config=self._models.VectorParams(size=dimensions, distance=self._models.Distance.COSINE),
        )

    def delete_collection(self, name: str) -> None:
        if self.collection_exists(name):
            self._client.delete_collection(collection_name=name)

    def upsert(
        self,
        collection_name: str,
        index_id: str,
        chunk_ids: tuple[str, ...],
        vectors: tuple[tuple[float, ...], ...],
    ) -> None:
        if len(chunk_ids) != len(vectors):
            raise ValueError("vector IDs and values must have equal lengths")
        points = [
            self._models.PointStruct(
                id=str(uuid.uuid5(uuid.NAMESPACE_URL, f"{index_id}:{chunk_id}")),
                vector=list(vector),
                payload={"chunk_id": chunk_id},
            )
            for chunk_id, vector in zip(chunk_ids, vectors, strict=True)
        ]
        if points:
            self._client.upsert(collection_name=collection_name, points=points, wait=True)

    def search(
        self,
        collection_name: str,
        vector: tuple[float, ...],
        *,
        limit: int,
    ) -> tuple[VectorSearchHit, ...]:
        response = self._client.query_points(
            collection_name=collection_name,
            query=list(vector),
            limit=limit,
            with_payload=True,
        )
        return tuple(
            VectorSearchHit(str(point.payload["chunk_id"]), float(point.score))
            for point in response.points
            if point.payload and isinstance(point.payload.get("chunk_id"), str)
        )

    def count(self, collection_name: str) -> int:
        return int(self._client.count(collection_name=collection_name, exact=True).count)

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._client.close()

    def __enter__(self) -> QdrantVectorStore:
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()
