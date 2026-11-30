"""The LLM judge, with Claude replaced by a fake client: offline, no API key, no cost."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from agent_eval.cli import main as cli_main
from agent_eval.runner import RunConfig, RunnerError, run

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
DATASET, RUBRIC = EXAMPLES / "rag_example_dataset.jsonl", EXAMPLES / "rag_rubric.json"


class FakeClaude:
    """Answers like the Messages API. `answer(user_text)` decides the JSON the 'judge' returns."""
    def __init__(self, answer, model="claude-opus-5-5", stop_reason="end_turn", in_tok=900, out_tok=300):
        self.calls, self._answer, self.model, self.stop, self.tokens = [], answer, model, stop_reason, (in_tok, out_tok)
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self._create))

    def _create(self, **kw):
        self.calls.append(kw)
        text = self._answer(kw["messages"][0]["content"])
        return SimpleNamespace(model=self.model, stop_reason=self.stop,
                               content=[SimpleNamespace(type="text", text=text)],
                               usage=SimpleNamespace(input_tokens=self.tokens[0], output_tokens=self.tokens[1],
                                                     cache_creation_input_tokens=0, cache_read_input_tokens=0))


def grounded_answer(user):
    # "fail" when the answer says 12 weeks but the passage says 16; otherwise pass, quoting real text.
    if "12 weeks" in user:
        return json.dumps({"insufficient_information": False, "verdict": "fail",
                           "reason": "The passage says 16 weeks.", "evidence": ["Parental leave is 16 weeks"]})
    if '"output.cited_passages": {}' in user:
        return json.dumps({"insufficient_information": True, "verdict": "fail", "reason": "No passages.", "evidence": []})
    return json.dumps({"insufficient_information": False, "verdict": "pass", "reason": "Supported.", "evidence": []})


def cfg(tmp_path, client, cap=5.0, **kw):
    return RunConfig(dataset_path=DATASET, rubric_path=RUBRIC, out_dir=tmp_path, judge=True, max_cost_usd=cap,
                     judge_client=client, **kw)


def test_judge_grades_and_records_cost_and_transcripts(tmp_path):
    fake = FakeClaude(grounded_answer)
    result = run(cfg(tmp_path, fake))
    v = {(x.case_id, x.criterion_id): x for x in result["verdicts"]}
    assert v[("rag-008", "answer_grounded")].status == "fail"                  # wrong number caught
    assert v[("rag-001", "answer_grounded")].status == "pass"
    assert v[("rag-007", "answer_grounded")].status == "not_applicable"        # no passages -> insufficient info, not a guess
    j = result["manifest"]["judge"]
    assert j["enabled"] and j["calls"] == len(fake.calls) == 12 and j["spent_usd"] > 0 and not j["budget_exhausted"]
    t = json.loads((result["run_dir"] / "judge_transcripts" / "rag-008__answer_grounded.json").read_text())
    assert t["model_served"] == "claude-opus-5-5" and "untrusted" in t["system"].lower()
    report = (result["run_dir"] / "report.md").read_text()
    assert "uncalibrated" in report and "of $5.00 cap" in report


def test_only_send_fields_leave_the_machine(tmp_path):
    fake = FakeClaude(grounded_answer)
    run(cfg(tmp_path, fake))
    sent = "\n".join(c["messages"][0]["content"] for c in fake.calls)
    assert "retrieved_ids" not in sent and "relevant_ids" not in sent and "synthetic" not in sent  # reference & metadata never sent
    assert all(c["output_config"]["format"]["type"] == "json_schema" for c in fake.calls)
    assert all(c["model"] == "claude-opus-5-5" and c["output_config"]["effort"] == "medium" for c in fake.calls)


def test_cap_stops_judging_and_reports_budget_exhausted(tmp_path):
    fake = FakeClaude(grounded_answer)
    result = run(cfg(tmp_path, fake, cap=0.09))                                # worst case per call ~$0.083: only one fits
    j = result["manifest"]["judge"]
    assert j["budget_exhausted"] and j["spent_usd"] <= 0.09 and len(fake.calls) == 1
    exhausted = [e for e in result["errors"] if e.failure_class == "budget_exhausted"]
    assert exhausted and len(fake.calls) + len(exhausted) == 12                # nothing graded beyond the cap
    assert not any(v.status == "fail" and v.criterion_id.startswith("answer_") and "cap" in v.reason for v in result["verdicts"])


@pytest.mark.parametrize("fake, failure", [
    (FakeClaude(grounded_answer, stop_reason="refusal"), "judge_refused"),
    (FakeClaude(grounded_answer, stop_reason="max_tokens"), "judge_truncated"),
    (FakeClaude(lambda u: "not json"), "judge_bad_output"),
])
def test_api_problems_are_errors_never_fails(tmp_path, fake, failure):
    result = run(cfg(tmp_path, fake))
    assert {e.failure_class for e in result["errors"] if e.criterion_id.startswith("answer_")} == {failure}
    assert not [v for v in result["verdicts"] if v.criterion_id.startswith("answer_") and v.status in ("pass", "fail")]


def test_fallback_model_and_unfound_evidence_are_flagged(tmp_path):
    fake = FakeClaude(lambda u: json.dumps({"insufficient_information": False, "verdict": "pass",
                                            "reason": "ok", "evidence": ["text that is not in the case"]}),
                      model="claude-opus-4-8")
    result = run(cfg(tmp_path, fake))
    r = next(v for v in result["verdicts"] if v.criterion_id == "answer_grounded" and v.status == "pass").reason
    assert "fallback model claude-opus-4-8" in r and "not found verbatim" in r
    assert result["manifest"]["judge"]["served_models"] == {"claude-opus-4-8": 12}


def test_judge_needs_a_cap_and_settings(tmp_path):
    with pytest.raises(RunnerError, match="max-cost-usd"):
        run(RunConfig(dataset_path=DATASET, rubric_path=RUBRIC, out_dir=tmp_path, judge=True, judge_client=FakeClaude(grounded_answer)))
    no_settings = tmp_path / "r.json"
    r = json.loads(RUBRIC.read_text()); r.pop("judge_settings"); no_settings.write_text(json.dumps(r))
    with pytest.raises(RunnerError, match="judge_settings"):
        run(RunConfig(dataset_path=DATASET, rubric_path=no_settings, out_dir=tmp_path, judge=True, max_cost_usd=5,
                      judge_client=FakeClaude(grounded_answer)))


def test_without_judge_flag_nothing_is_called(tmp_path):
    result = run(RunConfig(dataset_path=DATASET, rubric_path=RUBRIC, out_dir=tmp_path))
    assert {e.failure_class for e in result["errors"]} == {"judge_disabled"}


def test_dry_run_calls_nothing(capsys):
    assert cli_main(["run", "--dataset", str(DATASET), "--rubric", str(RUBRIC), "--dry-run", "--max-cost-usd", "5"]) == 0
    out = capsys.readouterr().out
    assert "12 judge call(s)" in out and "worst-case cost $" in out and "fits even in the worst case" in out
