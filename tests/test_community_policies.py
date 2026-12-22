"""Community policy packs in policies/community/ must be well formed and pass strict validation."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from predict_then_compile import PolicyCompiler

COMMUNITY_DIR = Path(__file__).resolve().parents[1] / "policies" / "community"
NOT_PACKS = {"README.md", "TEMPLATE.md"}
YAML_BLOCK = re.compile(r"^```yaml\n(.*?)^```", re.S | re.M)


def _packs() -> list[Path]:
    if not COMMUNITY_DIR.is_dir():
        return []
    return sorted(p for p in COMMUNITY_DIR.glob("*.md") if p.name not in NOT_PACKS)


def test_community_folder_has_an_example_pack():
    assert _packs(), "policies/community/ should contain at least one policy pack"


@pytest.mark.parametrize("pack", _packs(), ids=lambda p: p.name)
def test_community_policy_pack_loads_strictly(pack: Path):
    text = pack.read_text(encoding="utf-8")
    blocks = YAML_BLOCK.findall(text)
    assert len(blocks) == 1, f"{pack.name}: expected exactly one ```yaml block, found {len(blocks)}"
    policy = yaml.safe_load(blocks[0])
    assert isinstance(policy, dict), f"{pack.name}: the yaml block must be a mapping"
    compiler = PolicyCompiler(policy)  # strict validation is on by default
    rules = policy.get("rules") or []
    assert rules, f"{pack.name}: a policy pack should have at least one rule"
    missing = [i for i, rule in enumerate(rules, 1) if not rule.get("id")]
    assert not missing, f"{pack.name}: rules without an id: {missing}"
    # The pack compiles a plain record without error.
    result = compiler.compile(1, ["No Material Harm"], ["No Material Risk"])
    assert result.policy_id == compiler.policy_id
