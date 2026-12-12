# macOS source installation (secondary, unverified)

macOS is a **secondary compatibility environment**, not the product target. Kali Linux and other Debian-based distributions are primary. macOS evidence is currently absent.

Use a supported Python interpreter (declared 3.11–3.14, pending CI evidence), installed separately from the system Python:

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[rag,mcp,test]"
prometheus --help
prometheus mcp status
python -m pytest -q
```

The core-only install is `python -m pip install -e .`. The same entry point runs on Apple Silicon and Intel. Native bundles must be built separately on each architecture. Set `PROMETHEUS_HOME` for writable state and install Ollama/models and optional MCP binaries independently. Caido/HexStrike macOS behavior has not been verified.

For a native folder without an activated virtual environment on the destination machine, install `.[rag,mcp,portable]` on the matching macOS architecture and run `python tools/build_bundle.py`. Copy the entire `dist/bundles/darwin-<architecture>/prometheus/` folder and launch its `prometheus` executable. This bundle path has not yet been verified on a macOS host.
