from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import threading

import pytest

from core.boundary_gateway import BoundaryGateway, FILE_SEARCH_SCHEMA, KillSwitch, OperationSchema
from core.storage import AuditStore
from core.paths import PROJECT_ROOT


def gateway(tmp_path, **kwargs):
    audit = AuditStore(":memory:")
    return BoundaryGateway(tmp_path, audit, **kwargs), audit


def test_find_local_file_runs_through_gateway_and_audits(tmp_path):
    (tmp_path / "alpha_notes.txt").write_text("a useful local note", encoding="utf-8")
    gw, audit = gateway(tmp_path)
    result = gw.run("find_local_file: alpha")
    assert result["ok"] and result["results"][0]["name"] == "alpha_notes.txt"
    records = audit.recent()
    assert len(records) == 1 and records[0]["action"] == "find_local_file"
    assert records[0]["decision"] == "ALLOW"


def test_only_gateway_module_can_reach_file_driver():
    for path in PROJECT_ROOT.rglob("*.py"):
        if "tests" in path.parts or path.name == "boundary_gateway.py":
            continue
        source = path.read_text(encoding="utf-8", errors="ignore")
        assert "_LocalFileDriver" not in source and "__file_driver" not in source, str(path)


@pytest.mark.parametrize("message", [
    {"operation": 3, "params": {}},
    {"operation": "find_local_file", "params": {"query": [], "limit": 1}},
    {"operation": "find_local_file", "params": {"query": "a", "limit": 1, "extra": 2}},
    {"operation": "whatsapp.send", "params": {"message": "x"}},
    {"operation": "find_local_file", "params": {"query": "x", "limit": 1, "driver": {"ref": "object"}}},
])
def test_gateway_rejects_malformed_planner_ipc(tmp_path, message):
    gw, _ = gateway(tmp_path)
    with pytest.raises((ValueError, PermissionError)):
        decoded = gw._decode_planner_message(json.dumps(message))
        gw.execute(decoded)


def test_bad_effect_cardinality_rejected_on_schema_load():
    base = {"name": "x", "driver": "local_file", "parameters": []}
    for effects in ([], ["read_only_local", "external_send"]):
        with pytest.raises(ValueError):
            OperationSchema.load({**base, "effects": effects})


def test_parameter_rules_must_be_static_schema_data():
    invalid = {"name": "x", "driver": "local_file", "effects": ["read_only_local"],
               "parameters": [lambda value: True]}
    with pytest.raises(ValueError):
        OperationSchema.load(invalid)
    assert FILE_SEARCH_SCHEMA.parameters[0].name == "query"


@pytest.mark.parametrize("checkpoint", ["before_planning", "before_approval", "before_dispatch"])
def test_kill_switch_blocks_at_each_checkpoint(tmp_path, checkpoint):
    kill = KillSwitch()
    def flip(name):
        if name == checkpoint:
            kill.enabled = False
    gw, _ = gateway(tmp_path, kill_switch=kill, checkpoint_hook=flip)
    if checkpoint == "before_planning":
        with pytest.raises(PermissionError):
            gw.run("find_local_file: x")
    else:
        with pytest.raises(PermissionError):
            gw.execute({"operation": "find_local_file", "params": {"query": "x", "limit": 1}})


def test_planner_crash_and_hang_are_bounded(tmp_path, monkeypatch):
    gw, _ = gateway(tmp_path, planner_timeout=0.05)
    class Crash:
        def __init__(self, *a, **k): self.returncode = 1
        def communicate(self, *a, **k): return "", ""
    monkeypatch.setattr(subprocess, "Popen", Crash)
    with pytest.raises(RuntimeError): gw.plan("anything")
    class Hang:
        def __init__(self, *a, **k): self.killed = False
        def communicate(self, *a, **k):
            if self.killed: return "", ""
            raise subprocess.TimeoutExpired("planner", 0.05)
        def kill(self): self.killed = True
    monkeypatch.setattr(subprocess, "Popen", Hang)
    with pytest.raises(TimeoutError): gw.plan("anything")

