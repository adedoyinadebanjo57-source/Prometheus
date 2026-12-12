# SPDX-License-Identifier: AGPL-3.0-only
"""Approved input retrieval remains bounded and independent of assessment data."""

import hashlib
import importlib.util
import io
import json
import zipfile
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "native_provisioning", Path(__file__).resolve().parents[1] / "tools/qa/provision_native_inputs.py"
)
provisioning = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(provisioning)


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/project/file",
        "https://github.com.evil.invalid/file",
        "https://github.com@evil.invalid/file",
        "https://user:secret@github.com/file",
        "https://github.com:444/file",
        "file:///tmp/input",
        "https://github.com/file#fragment",
        "https://github.com/file\n",
    ],
)
def test_unapproved_download_and_redirect_destinations_are_rejected(url):
    with pytest.raises(ValueError):
        provisioning.checked_url(url)
    with pytest.raises(ValueError):
        provisioning.OfficialRedirects().redirect_request(None, None, 302, "", {}, url)


@pytest.mark.parametrize(
    "name", ["../archive.zip", "C:\\private.zip", "/absolute", "dir/file.zip", "..", "input\n.zip"]
)
def test_release_metadata_cannot_escape_managed_cache(name):
    with pytest.raises(ValueError):
        provisioning.asset_filename(name)


def test_download_reuses_only_exact_bounded_bytes_without_network(tmp_path, monkeypatch):
    path = tmp_path / "archive.zip"
    path.write_bytes(b"approved")
    monkeypatch.setattr(
        provisioning.urllib.request,
        "build_opener",
        lambda *args: pytest.fail("cached input should not contact a server"),
    )
    digest = hashlib.sha256(b"approved").hexdigest()
    provisioning.download("https://github.com/test/archive.zip", path, digest, 100)
    with pytest.raises(ValueError, match="exceeds limit"):
        provisioning.download("https://github.com/test/archive.zip", path, digest, 2)
    with pytest.raises(ValueError, match="differs"):
        provisioning.download("https://github.com/test/archive.zip", path, "0" * 64, 100)
    assert path.read_bytes() == b"approved"


@pytest.mark.parametrize(
    "content,maximum,expected,error",
    [
        (b"approved", 100, hashlib.sha256(b"approved").hexdigest(), None),
        (b"too long", 2, hashlib.sha256(b"too long").hexdigest(), "bounded"),
        (b"wrong", 100, "0" * 64, "digest"),
    ],
)
def test_download_checks_exact_bytes_and_limits(tmp_path, monkeypatch, content, maximum, expected, error):
    class Opener:
        def open(self, request, timeout):
            assert request.full_url == "https://github.com/test/archive.zip"
            return io.BytesIO(content)

    monkeypatch.setattr(provisioning.urllib.request, "build_opener", lambda *args: Opener())
    path = tmp_path / "archive.zip"
    if error:
        with pytest.raises(ValueError, match=error):
            provisioning.download("https://github.com/test/archive.zip", path, expected, maximum)
    else:
        provisioning.download("https://github.com/test/archive.zip", path, expected, maximum)
        assert path.read_bytes() == content


def test_provisioning_keeps_provenance_and_refuses_replacement(tmp_path, monkeypatch):
    metadata = tmp_path / "metadata"
    metadata.mkdir()
    root = tmp_path / "native"
    monkeypatch.setattr(provisioning, "VERSIONS", {"httpx": "1.9.0"})
    assets = []
    content = {}
    checksums = []
    for platform, magic in [("windows", b"MZ"), ("linux", b"\x7fELF")]:
        stream = io.BytesIO()
        binary_name = "httpx.exe" if platform == "windows" else "httpx"
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr(binary_name, magic + b"synthetic")
            archive.writestr("LICENSE", "Synthetic license fixture")
            archive.writestr("../must-not-extract", "ignored")
        name = f"httpx_1.9.0_{platform}_amd64.zip"
        data = stream.getvalue()
        digest = hashlib.sha256(data).hexdigest()
        content[name] = data
        checksums.append(f"{digest}  {name}")
        assets.append(
            {"name": name, "digest": "sha256:" + digest, "browser_download_url": "https://github.com/test/" + name}
        )
    checksum_name = "httpx_1.9.0_checksums.txt"
    content[checksum_name] = ("\n".join(checksums) + "\n").encode()
    assets.append(
        {
            "name": checksum_name,
            "digest": "sha256:" + hashlib.sha256(content[checksum_name]).hexdigest(),
            "browser_download_url": "https://github.com/test/" + checksum_name,
        }
    )
    (metadata / "httpx-release.json").write_text(
        json.dumps({"tag_name": "v1.9.0", "assets": assets, "html_url": "https://github.com/test/releases/v1.9.0"})
    )

    def download(url, destination, expected, maximum):
        destination.parent.mkdir(parents=True, exist_ok=True)
        data = content[url.rsplit("/", 1)[-1]]
        assert len(data) < maximum and hashlib.sha256(data).hexdigest() == expected
        destination.write_bytes(data)

    monkeypatch.setattr(provisioning, "download", download)
    rows = provisioning.provision(metadata, root)
    assert len(rows) == 2 and all(not row["target_execution_enabled"] for row in rows)
    assert (root / "httpx/PROVENANCE.json").exists()
    assert not (root / "httpx/must-not-extract").exists()
    binary = root / "httpx/httpx.exe"
    binary.write_bytes(b"existing changed binary")
    with pytest.raises(ValueError, match="replace an existing executable"):
        provisioning.provision(metadata, root)
    assert binary.read_bytes() == b"existing changed binary"
