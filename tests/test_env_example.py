"""`.env.example` documents every setting and parses to exactly the built-in defaults."""

from __future__ import annotations

import re
import shutil
from pathlib import Path

from causalgate.config import Settings

ROOT = Path(__file__).resolve().parent.parent


def test_env_example_mentions_every_setting():
    text = (ROOT / ".env.example").read_text()
    mentioned = set(re.findall(r"\bCG_([A-Z0-9_]+)=", text))
    missing = {n.upper() for n in Settings.model_fields} - mentioned
    assert not missing, f".env.example does not document: {sorted(missing)}"


def test_env_example_parses_to_the_defaults(tmp_path, monkeypatch):
    for name in Settings.model_fields:
        monkeypatch.delenv(f"CG_{name.upper()}", raising=False)
    shutil.copy(ROOT / ".env.example", tmp_path / ".env")
    monkeypatch.chdir(tmp_path)
    from_file = Settings()
    defaults = Settings(_env_file=None)
    assert from_file.model_dump() == defaults.model_dump()
