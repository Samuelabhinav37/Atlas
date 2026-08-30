"""
Unit tests for the normalized tool-call IR (`atlas.core.ir`).
"""

from atlas.core.ir import (
    CallSource,
    NormalizedToolCall,
    NormalizedToolResult,
    ResultPart,
    ResultPartKind,
    TaintLabel,
)
from atlas.models import NormalizedToolCall as ReExported


def test_from_legacy_round_trips_tool_and_args():
    args = {"query": "SELECT 1", "readonly": True}
    call = NormalizedToolCall.from_legacy("sql_query", args)
    assert call.to_legacy() == ("sql_query", args)


def test_from_legacy_defaults():
    call = NormalizedToolCall.from_legacy("read_file", {"path": "/tmp/x"})
    assert call.source == CallSource.FRAMEWORK
    assert call.arguments_partial is False
    assert call.server_origin is None
    assert call.parent_call_id is None
    assert call.call_id  # non-empty


def test_call_id_is_stable_for_a_given_call_object():
    call = NormalizedToolCall.from_legacy("t", {})
    assert call.call_id == call.call_id
    # ...and distinct calls get distinct ids
    assert NormalizedToolCall.from_legacy("t", {}).call_id != call.call_id


def test_from_legacy_tolerates_none_args():
    call = NormalizedToolCall.from_legacy("t")
    assert call.to_legacy() == ("t", {})


def test_from_legacy_copies_args_so_caller_dict_is_not_aliased():
    src = {"query": "SELECT 1"}
    call = NormalizedToolCall.from_legacy("sql_query", src)
    call.arguments["query"] = "MUTATED"
    assert src["query"] == "SELECT 1"


def test_models_reexport_is_the_same_class():
    assert ReExported is NormalizedToolCall


def test_result_and_taint_defaults():
    result = NormalizedToolResult(call_id="c1")
    assert result.parts == []
    assert result.is_error is False
    assert isinstance(result.taint, TaintLabel)
    assert result.taint.trust == "trusted"
    assert result.taint.policies == set()


def test_result_part_kinds():
    part = ResultPart(kind=ResultPartKind.RESOURCE_LINK, uri="file:///x", mime="text/plain")
    assert part.kind == "resource_link"
