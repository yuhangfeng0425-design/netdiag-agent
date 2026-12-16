"""Local acceptance harness. Fixed offline executable, no switch in product UI."""
from pathlib import Path
from app.main import render

render(Path(__file__).resolve().with_name("s62_guard.py"))
