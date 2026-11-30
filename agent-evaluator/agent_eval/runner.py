from __future__ import annotations

import json
import platform
import secrets
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from . import __version__
from .cases import hash_dataset, load_cases
from .checks import builtin
from .checks.builtin import STATUS_ERROR, STATUS_NOT_APPLICABLE, CheckContext
from .report import render_report
from .rubric import Rubric, hash_rubric, load_rubric, validate_rubric


class RunnerError(Exception):
    pass


@dataclass(frozen=True)
class RunConfig:
    dataset_path: Path
    rubric_path: Path
    out_dir: Path
    allow_network: bool = False
    network_timeout: float = 5.0
    judge: bool = False                 # opt-in (NFR-5): makes paid Claude API calls
    max_cost_usd: float | None = None   # required when judge is on: hard per-run cap
    judge_client: Any = None            # tests inject a fake client


@dataclass(frozen=True)
class Verdict:
    case_id: str
    criterion_id: str
    severity: str
    status: str
    reason: str
    evidence: Any = None


@dataclass(frozen=True)
class EvalError:
    case_id: str
    criterion_id: str
    failure_class: str
    message: str


def _run_folder_name(rubric: Rubric) -> str:
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    safe_name = "".join(c if c.isalnum() or c in "-_." else "-" for c in rubric.name)
    # A short random suffix avoids collisions between two runs started in the same second;
    # it doesn't affect reproducibility, which is tracked via the dataset/rubric hashes instead.
    return f"{stamp}-{safe_name}-{secrets.token_hex(3)}"


def run(config: RunConfig) -> dict[str, Any]:
    cases = load_cases(config.dataset_path)
    rubric = load_rubric(config.rubric_path)

    problems = validate_rubric(rubric, builtin.known_checks())
    if problems:
        raise RunnerError("rubric failed validation:\n  " + "\n  ".join(problems))

    judge = None
    budget = None
    if config.judge:
        from .judge import Budget, Judge, JudgeConfigError, JudgeSettings
        if config.max_cost_usd is None or config.max_cost_usd <= 0:
            raise RunnerError("the judge needs a positive --max-cost-usd: there is no default budget")
        try:
            settings = JudgeSettings.from_rubric(rubric.judge_settings)
            budget = Budget(cap_usd=float(config.max_cost_usd))
            judge = Judge(settings, budget, client=config.judge_client)
        except JudgeConfigError as exc:
            raise RunnerError(str(exc)) from exc
    transcripts: list[tuple[str, str, dict]] = []

    started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    context = CheckContext(
        all_cases=tuple(cases),
        allow_network=config.allow_network,
        network_timeout=config.network_timeout,
    )

    verdicts: list[Verdict] = []
    errors: list[EvalError] = []

    for case in cases:
        for criterion in rubric.criteria:
            if not criterion.applies(case.tags):
                verdicts.append(
                    Verdict(
                        case.id,
                        criterion.id,
                        criterion.severity,
                        STATUS_NOT_APPLICABLE,
                        "criterion's applies_to tags do not match this case",
                    )
                )
                continue
            if criterion.type == "judge":
                if judge is None:
                    errors.append(EvalError(case.id, criterion.id, "judge_disabled",
                                            "judge criteria need --judge --max-cost-usd <amount> (paid API calls)"))
                    continue
                outcome = judge.grade(case, criterion)
                if outcome.transcript is not None:
                    transcripts.append((case.id, criterion.id, outcome.transcript))
                if outcome.status == STATUS_ERROR:
                    errors.append(EvalError(case.id, criterion.id, outcome.failure_class, outcome.reason))
                else:
                    verdicts.append(Verdict(case.id, criterion.id, criterion.severity, outcome.status,
                                            outcome.reason, outcome.evidence))
                continue

            check_type = criterion.check.get("type")
            params = criterion.check.get("params", {})
            result = builtin.run_check(check_type, case, params, context)
            if result.status == STATUS_ERROR:
                errors.append(EvalError(case.id, criterion.id, "check_error", result.reason))
            else:
                verdicts.append(
                    Verdict(case.id, criterion.id, criterion.severity, result.status, result.reason, result.evidence)
                )

    run_id = _run_folder_name(rubric)
    run_dir = config.out_dir / run_id
    run_dir.mkdir(parents=True, exist_ok=False)

    with (run_dir / "results.jsonl").open("w", encoding="utf-8") as fh:
        for v in sorted(verdicts, key=lambda v: (v.case_id, v.criterion_id)):
            fh.write(json.dumps(asdict(v), default=str) + "\n")

    if transcripts:
        tdir = run_dir / "judge_transcripts"
        tdir.mkdir()
        for case_id, crit_id, t in sorted(transcripts, key=lambda x: (x[0], x[1])):
            safe = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in f"{case_id}__{crit_id}")
            (tdir / f"{safe}.json").write_text(json.dumps(t, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    with (run_dir / "errors.jsonl").open("w", encoding="utf-8") as fh:
        for e in sorted(errors, key=lambda e: (e.case_id, e.criterion_id)):
            fh.write(json.dumps(asdict(e)) + "\n")

    manifest = {
        "run_id": run_id,
        "harness_version": __version__,
        "python_version": sys.version.split()[0],
        "platform": platform.platform(),
        "rubric": {
            "name": rubric.name,
            "version": rubric.version,
            "hash": hash_rubric(rubric),
            "source": str(config.rubric_path),
        },
        "dataset": {"path": str(config.dataset_path), "hash": hash_dataset(cases), "case_count": len(cases)},
        "settings": {"allow_network": config.allow_network, "network_timeout": config.network_timeout},
        "judge": {"enabled": False} if judge is None else {
            "enabled": True, "model": judge.settings.model, "effort": judge.settings.effort,
            "max_tokens": judge.settings.max_tokens, "send_fields": judge.settings.send_fields,
            "cap_usd": budget.cap_usd, "spent_usd": round(budget.spent_usd, 6), "calls": budget.calls,
            "budget_exhausted": budget.exhausted, "served_models": dict(sorted(budget.served_models.items())),
            "calibrated": False,
        },
        "started_at": started_at,
        "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    (run_dir / "run.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    report_md = render_report(rubric, verdicts, errors, manifest)
    (run_dir / "report.md").write_text(report_md, encoding="utf-8")

    return {"run_dir": run_dir, "manifest": manifest, "verdicts": verdicts, "errors": errors}
