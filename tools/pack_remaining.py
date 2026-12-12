# Save as pack_diff.py in the repository root.
#   python .\pack_diff.py --since <dec3_commit>   # only changes + new files (smallest, 1-3 files)
#   python .\pack_diff.py --full-core             # full src/ + config/ + docs/ at 380 KB/file (~6-9 files)
#   python .\pack_diff.py --full-core --max-kb 500  # override size cap if needed
from __future__ import annotations

import argparse
import subprocess
from pathlib import Path

ROOT = Path(".").resolve()
ALLOW_DIRS = ("src/prometheus", "config", "docs")
ALLOW_EXTS = {".py", ".md", ".yaml", ".yml", ".toml"}  # skips generated .json dumps in docs/
SKIP_ROOT_FILES = {"LICENSE", "PACKAGE_MANIFEST.json"}


def is_core_file(rel: str) -> bool:
    p = Path(rel)
    if "__pycache__" in p.parts or p.suffix.lower() not in ALLOW_EXTS:
        return False
    if len(p.parts) == 1:
        return p.name not in SKIP_ROOT_FILES and p.suffix.lower() in {".md", ".toml"}
    return any(rel.startswith(prefix + "/") for prefix in ALLOW_DIRS)


def run_git(*args: str) -> bytes:
    return subprocess.check_output(["git", *args], cwd=ROOT)


def write_chunks(prefix: str, entries: list[tuple[str, str]], max_bytes: int) -> None:
    for old in ROOT.glob(f"{prefix}_*.txt"):
        old.unlink()
    idx, buf, buf_size, buf_lines = 1, [], 0, 0
    for _rel, entry in entries:
        size = len(entry.encode("utf-8"))
        lines = entry.count("\n")
        if buf and buf_size + size > max_bytes:
            out = ROOT / f"{prefix}_{idx:02d}.txt"
            out.write_text("".join(buf), encoding="utf-8")
            print(f"Wrote {out.name} | {buf_lines:>6,} lines | {out.stat().st_size:>9,} bytes")
            idx, buf, buf_size, buf_lines = idx + 1, [], 0, 0
        buf.append(entry)
        buf_size += size
        buf_lines += lines
    if buf:
        out = ROOT / f"{prefix}_{idx:02d}.txt"
        out.write_text("".join(buf), encoding="utf-8")
        print(f"Wrote {out.name} | {buf_lines:>6,} lines | {out.stat().st_size:>9,} bytes")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--since", default="HEAD", help="Git ref to diff against (default: HEAD).")
    parser.add_argument("--full-core", action="store_true", help="Pack full core files instead of diffs.")
    parser.add_argument("--max-kb", type=int, default=380, help="Max KB per bundle (default: 380).")
    parser.add_argument("--skip-over-kb", type=int, default=250, help="Skip single generated files above this KB.")
    args = parser.parse_args()

    entries: list[tuple[str, str]] = []
    skipped: list[str] = []

    if args.full_core:
        rels = run_git("ls-files", "--cached", "--others", "--exclude-standard", "-z").decode("utf-8", "replace").split("\0")
        for rel in sorted(r for r in rels if r and is_core_file(r) and (ROOT / r).is_file()):
            size = (ROOT / rel).stat().st_size
            if size > args.skip_over_kb * 1024:
                skipped.append(f"{rel} ({size / 1024:.1f} KB)")
                continue
            text = (ROOT / rel).read_text(encoding="utf-8", errors="replace")
            entries.append((rel, f"\n==================== FILE: {rel} ====================\n{text}\n"))
    else:
        changed = run_git("diff", "--name-only", args.since, "-z").decode("utf-8", "replace").split("\0")
        untracked = run_git("ls-files", "--others", "--exclude-standard", "-z").decode("utf-8", "replace").split("\0")

        for rel in sorted(r for r in changed if r and is_core_file(r)):
            diff_text = run_git("diff", args.since, "--", rel).decode("utf-8", "replace")
            if diff_text.strip():
                entries.append((rel, f"\n==================== DIFF: {rel} ====================\n{diff_text}\n"))

        for rel in sorted(r for r in untracked if r and is_core_file(r) and (ROOT / r).is_file()):
            size = (ROOT / rel).stat().st_size
            if size > args.skip_over_kb * 1024:
                skipped.append(f"{rel} ({size / 1024:.1f} KB)")
                continue
            text = (ROOT / rel).read_text(encoding="utf-8", errors="replace")
            entries.append((rel, f"\n==================== NEW FILE: {rel} ====================\n{text}\n"))

    if not entries:
        print("No new or modified core files found.")
        return

    write_chunks("core_update", entries, args.max_kb * 1024)

    largest = sorted(entries, key=lambda item: len(item[1].encode("utf-8")), reverse=True)[:5]
    print("\nTop 5 largest packed entries:")
    for rel, content in largest:
        print(f"  - {rel:<45} {len(content.encode('utf-8')) / 1024:6.1f} KB")
    if skipped:
        print("\nSkipped oversized files (re-run with higher --skip-over-kb if needed):")
        for item in skipped:
            print("  -", item)


if __name__ == "__main__":
    main()