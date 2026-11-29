# SPDX-License-Identifier: AGPL-3.0-only
"""Every registry of signable command kinds names the same kinds.

A kind missing from one list fails far from where it was added: issue #58
shipped ``query_event_log`` absent from the agent's verifier allowlist, so every
signed event log query was refused on the endpoint. The agent side of this
check is ``agent/internal/verify/verify_kinds_test.go``, against the same
contract schemas. See ``docs/agents/adding-a-command-kind.md``.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.core.command_envelope import SUPPORTED_COMMAND_KINDS
from app.models.models import CommandKind

CONTRACTS = Path(__file__).resolve().parents[2] / "contracts"


def _schema_kinds(contract: str) -> set[str]:
    schema = json.loads((CONTRACTS / f"{contract}.schema.json").read_text(encoding="utf-8"))
    return set(schema["properties"]["kind"]["enum"])


def test_envelope_kinds_match_the_command_kind_enum():
    assert set(SUPPORTED_COMMAND_KINDS) == {kind.value for kind in CommandKind}


@pytest.mark.parametrize("contract", ["command-v2", "command-v3"])
def test_contract_schema_kinds_match_the_command_kind_enum(contract):
    assert _schema_kinds(contract) == {kind.value for kind in CommandKind}
