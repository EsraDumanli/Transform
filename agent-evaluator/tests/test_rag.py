"""RAG checks and the RAG example rubric (offline, no network)."""

import json
from pathlib import Path

from agent_eval.cases import Case, load_cases
from agent_eval.checks.builtin import CheckContext, run_check

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
CTX = CheckContext(all_cases=())


def case(output=None, reference=None, answerable=True, tags=("answerable",)):
    return Case(id="c", subject="rag", input={"question": "q", "answerable": answerable},
                output=output or {}, reference=reference, tags=tuple(tags))


RECALL = {"retrieved_field": "output.retrieved_ids", "relevant_field": "reference.relevant_ids", "k": 2}


def test_retrieval_recall():
    ok = case({"retrieved_ids": ["a", "b", "c"]}, {"relevant_ids": ["b"]})
    assert run_check("retrieval_recall", ok, RECALL, CTX).status == "pass"
    late = case({"retrieved_ids": ["a", "b", "c"]}, {"relevant_ids": ["c"]})
    r = run_check("retrieval_recall", late, RECALL, CTX)
    assert r.status == "fail" and r.evidence["ranks"] == {"c": 3}           # retrieved, but ranked too low
    none = case({"retrieved_ids": ["a"]}, {"relevant_ids": []})
    assert run_check("retrieval_recall", none, RECALL, CTX).status == "not_applicable"
    assert run_check("retrieval_recall", ok, {**RECALL, "k": 0}, CTX).status == "error"
    assert run_check("retrieval_recall", ok, {"retrieved_field": "output.retrieved_ids"}, CTX).status == "error"  # no silent defaults


CITES = {"cited_field": "output.cited_ids", "retrieved_field": "output.retrieved_ids", "min_citations": 1}


def test_citations_supported():
    assert run_check("citations_supported", case({"cited_ids": ["a"], "retrieved_ids": ["a", "b"]}), CITES, CTX).status == "pass"
    r = run_check("citations_supported", case({"cited_ids": ["z"], "retrieved_ids": ["a"]}), CITES, CTX)
    assert r.status == "fail" and r.evidence == ["z"]                       # phantom citation
    assert run_check("citations_supported", case({"cited_ids": [], "retrieved_ids": ["a"]}), CITES, CTX).status == "fail"
    assert run_check("citations_supported", case({"cited_ids": "a", "retrieved_ids": ["a"]}), CITES, CTX).status == "error"


ABST = {"answerable_field": "input.answerable", "answer_field": "output.answer",
        "abstain_pattern": r"don't have enough information|cannot find"}


def test_abstention_all_four_combinations():
    def status(answer, answerable):
        return run_check("abstention", case({"answer": answer}, answerable=answerable), ABST, CTX).status
    assert status("I don't have enough information.", False) == "pass"     # correct "I don't know"
    assert status("It's on Friday.", False) == "fail"                       # invented answer
    assert status("I cannot find that.", True) == "fail"                    # false "I don't know"
    assert status("20 days.", True) == "pass"
    bad = run_check("abstention", case({"answer": "x"}), {**ABST, "abstain_pattern": "("}, CTX)
    assert bad.status == "error"


def test_reference_match_with_reference_path():
    c = case({"answer": "20 Days"}, {"answer": "20 days", "relevant_ids": ["a"]})
    params = {"field": "output.answer", "reference_path": "reference.answer", "normalize": True}
    assert run_check("reference_match", c, params, CTX).status == "pass"
    assert run_check("reference_match", case({"answer": "x"}, {"relevant_ids": []}), params, CTX).status == "not_applicable"


def test_example_rubric_catches_each_planted_mistake(tmp_path):
    from agent_eval.runner import RunConfig, run
    cases = load_cases(EXAMPLES / "rag_example_dataset.jsonl")
    assert all(c.metadata.get("synthetic") is True for c in cases)          # never mistaken for real data
    result = run(RunConfig(dataset_path=EXAMPLES / "rag_example_dataset.jsonl",
                           rubric_path=EXAMPLES / "rag_rubric.json", out_dir=tmp_path))
    fails = {(v.case_id, v.criterion_id) for v in result["verdicts"] if v.status == "fail"}
    assert fails == {
        ("rag-003", "retrieval_recall_at_5"),
        ("rag-004", "retrieval_recall_at_5"), ("rag-004", "citations_from_retrieved"),
        ("rag-006", "correct_abstention"),
        ("rag-007", "correct_abstention"), ("rag-007", "citations_from_retrieved"),
        ("rag-007", "short_answer_matches_reference"),
        ("rag-008", "short_answer_matches_reference"),
    }
