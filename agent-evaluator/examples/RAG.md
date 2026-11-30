# Evaluating a RAG assistant

Files:
- `rag_rubric.json`: the criteria.
- `rag_example_dataset.jsonl`: **8 made-up cases** (each marked `"synthetic": true`), most with one deliberate mistake, so you can see each check catch something.

Replace the example cases with your assistant's real answers before drawing any conclusions.

## Run it

```bash
agent-eval run --dataset examples/rag_example_dataset.jsonl --rubric examples/rag_rubric.json --out runs/
```

Open `runs/<timestamp>-rag-assistant-…/report.md`.

## Case format (one JSON object per line)

```json
{"id": "rag-001", "subject": "rag-assistant", "tags": ["answerable", "short-answer"],
 "input":     {"question": "How many vacation days do new employees get?", "answerable": true},
 "output":    {"answer": "20 days",
               "retrieved_ids": ["handbook#12", "handbook#3", "benefits#1"],
               "cited_ids": ["handbook#12"]},
 "reference": {"answer": "20 days", "relevant_ids": ["handbook#12"]}}
```

| Field | Who fills it | Meaning |
|---|---|---|
| `input.question` | you (test set) | the question asked |
| `input.answerable` | you (test set) | `true` if your documents contain the answer, `false` if they don't. Include both kinds of question. |
| `output.answer` | your assistant | its answer text |
| `output.retrieved_ids` | your assistant | IDs of the chunks it retrieved, **best first**. Use any stable ID, e.g. `<doc>#<chunk number>`. |
| `output.cited_ids` | your assistant | chunk IDs the answer cites (empty when it says it can't answer) |
| `output.cited_passages` | your assistant, optional | `{chunk ID: chunk text}` for the cited chunks. Needed only by the judge criteria ("is every claim supported?"). Without it, the judge answers "insufficient information". The text **is sent to the Anthropic API** when the judge runs. |
| `reference.relevant_ids` | you (test set) | the chunk(s) that actually contain the answer (empty for unanswerable questions) |
| `reference.answer` | you (test set), optional | the expected answer, for short factual answers only (tag the case `short-answer`) |
| `tags` | you | `answerable` or `unanswerable`, plus `short-answer` where it applies |

**Important:** `input.answerable`, `reference.*` and the tags are the **answer key**. A person must write or check them. If a model writes them, you'd be grading your assistant against another model's opinion.

## Exporting your assistant's answers

Your RAG code already has the question, the retrieved chunks and the answer at the moment it responds. Write one line per test question:

```python
import json

def record_case(case_id, question, answerable, retrieved_chunks, answer, cited_ids, reference, tags, out):
    out.write(json.dumps({
        "id": case_id, "subject": "rag-assistant", "tags": tags,
        "input": {"question": question, "answerable": answerable},
        "output": {"answer": answer,
                   "retrieved_ids": [c["id"] for c in retrieved_chunks],   # best first
                   "cited_ids": cited_ids},
        "reference": reference,                                           # from your answer key
    }) + "\n")
```

To fill `cited_ids`, ask the assistant to cite chunk IDs in its answer (e.g. `[handbook#12]`) and extract them, or return them as structured output.

## What each criterion tells you

| Criterion | Stage | Fails when | Usual fix |
|---|---|---|---|
| `retrieval_recall_at_5` | **retrieval** | the chunk with the answer isn't in the top 5. The reason shows its actual rank, or `None` if it wasn't retrieved at all. | ranked low: add a **reranker**, or retrieve more and rerank. Not retrieved: **hybrid search** (keywords + embeddings), better **chunking**, **query rewriting**, a better **embedding model**, contextual chunk headers. |
| `citations_from_retrieved` | generation | no citation, or a citation of a chunk that was never retrieved (an invented source) | prompt: "answer only from the passages and cite their IDs"; structured output for citations; a verification step |
| `correct_abstention` | generation | answered an unanswerable question (invention), **or** said "I don't know" when the answer was there | add explicit "say you don't have enough information" instructions; check that the retrieved text actually contains the answer; for false abstentions, check chunking (is the answer split across chunks?) |
| `short_answer_matches_reference` | generation | the right chunk was retrieved, but the answer is wrong | prompt ordering (documents first, question last); "quote the relevant line, then answer"; more reasoning or effort; a stronger model |
| `answer_grounded`, `answer_complete` | generation | Claude judge: a claim isn't supported by the cited text, or part of the question is left unanswered | same as above; grounding failures usually mean the prompt doesn't insist on "only from the passages" |

**Read retrieval first.** If `retrieval_recall_at_5` fails for a case, the generation criteria for that case mostly tell you about missing input, not the model.

## Measuring a change (e.g. new chunks or embeddings)

1. Keep the **same test questions and answer key**.
2. Run your assistant **before** the change and export the cases, then run the evaluator.
3. Make **one** change: re-chunk, re-embed with a new model, add a reranker, change the prompt.
4. Run the assistant **again** on the same questions, export, and evaluate.
5. Compare the pass rates per criterion. Compare mode, showing which cases flipped, is planned for M5; until then, compare the two `report.md` files.

Use enough questions. With 100, scores naturally wobble by about ±7 points between runs, so a few points' difference may be noise.

## Running the Claude judge

The two judge criteria need paid API calls, so they only run when you ask, and always under a cap:

```bash
export ANTHROPIC_API_KEY=…        # in your own Terminal, never in a file or chat
```

```bash
agent-eval run --dataset … --rubric examples/rag_rubric.json --dry-run --max-cost-usd 5
```

```bash
agent-eval run --dataset … --rubric examples/rag_rubric.json --judge --max-cost-usd 5
```

- **`--dry-run`** calls nothing. It prints how many judge calls the run would make and the worst-case cost.
- **The cap is enforced before each call,** using that call's worst case. If the next call might go over, judging stops, and the remaining items are reported as `budget_exhausted`, never as failures.
- **Each call's exact input and output** is saved in `judge_transcripts/` in the run folder, so you can check what was sent and why it graded that way.
- **The judge is uncalibrated** until you compare it with your own labels (milestone M4). Treat its verdicts as a second opinion, not a fact.
