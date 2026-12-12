# Windows source installation (secondary compatibility)

Windows is a **secondary compatibility environment**, not the product target. Kali Linux and other Debian-based distributions are primary; native Kali/Debian acceptance is required before claiming the product is ready. Keep Windows-specific paths out of core code.

Use a supported Python interpreter (currently declared 3.11–3.14, pending matrix evidence). In PowerShell:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[rag,mcp,test]"
prometheus --help
prometheus mcp status
python -m pytest -q
```

Use `python -m pip install -e .` for core only. `prometheus` is the only installed command. The existing Windows portable folder is documented in [first run](first-run-windows.md). Ollama, model weights, Caido and HexStrike are installed separately when needed. Set `PROMETHEUS_HOME` to a writable folder if data should live outside the working directory.
