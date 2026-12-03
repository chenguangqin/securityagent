"""Run store: per-run directory, work artifacts, redaction, and atomic commit.

Responsibilities (TASK-003):

- Exclusive run directory creation under a configurable base dir, with a fresh
  run id generated on collision.
- ``findings.work.jsonl``: append-only work artifact, flushed + fsynced after
  every line (REQ-06(3): persisted before the next model call).
- ``events.jsonl``: tool/model/persist/reject events, one JSON per line,
  redacted *before* hitting disk.
- Redaction filter over every string field of the report object (including
  report-level metadata such as ``target``/``run_id``/``config``/``usage``),
  the rendered markdown, and each log line.
- Commit sequence with a single success point: assemble report -> budget
  settlement -> redact -> jsonschema validation (INV-3: no placement when
  invalid) -> write ``report.md`` -> atomically ``os.rename`` ``report.json``
  into place. Any interruption before the rename leaves the run incomplete;
  after the rename there is no step left that can fail.
"""

from __future__ import annotations

import json
import math
import os
import re
import secrets
import time
from collections import Counter
from pathlib import Path
from typing import Any, Mapping, Sequence

#: External contract (read-only): <repo root>/eval/contract/findings.schema.json
DEFAULT_SCHEMA_PATH = (
    Path(__file__).resolve().parents[4] / "eval" / "contract" / "findings.schema.json"
)

_RUN_ID_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
_MAX_MKDIR_RETRIES = 100

REDACTED_MARK = "…[redacted]"
_ENTROPY_THRESHOLD = 3.5  # bits/char over candidates of length >= 20

#: USD per million tokens for the usage cost estimate (COR-05, overridable).
PRICE_PER_MTOK = {"input": 3.0, "output": 15.0}


class RunStoreError(Exception):
    """Base error for run store failures."""


class BudgetExceededError(RunStoreError):
    """Cumulative usage exceeded the configured budget; run ends incomplete."""


class ReportValidationError(RunStoreError):
    """Report failed the findings schema; report.json is not placed (INV-3)."""


# --------------------------------------------------------------------- redaction

_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*-----.*?-----END [A-Z0-9 ]*-----", re.DOTALL
)
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")

#: Common secret-bearing key names (S06/COR-03). Used both by the free-text
#: key=value rule and by the structural rule in :func:`redact_obj`.
SENSITIVE_KEY_NAMES = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "access_key",
    "private_key",
    "authorization",
    "credential",
)
_SENSITIVE_KEYS = frozenset(SENSITIVE_KEY_NAMES)

# key[:=]value with optionally-quoted key and optionally-quoted value, e.g.
#   password=hunter2 | "password": "hunter2" | 'secret' = '...'
_KV_RE = re.compile(
    r"(?i)([\"']?)\b(" + "|".join(SENSITIVE_KEY_NAMES) + r")\b\1"
    r"(\s*[:=]\s*)"
    r"(\"[^\"\n]+\"|'[^'\n]+'|[^\s,;]+)"
)

# '/' and '-' are part of the candidate class (S06: base64url / AWS secret
# style tokens), with explicit carve-outs in _entropy_repl so paths, run ids,
# UUIDs and kebab-case identifiers stay untouched.
_HIGH_ENTROPY_RE = re.compile(r"[A-Za-z0-9+=_/-]{20,}")
_PURE_PATH_RE = re.compile(r"[\w.\-]+(?:/[\w.\-]+)+")
_RUN_ID_LIKE_RE = re.compile(r"\d{8}T\d{6}Z-\d+-[a-z0-9]{4}")
_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
    r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)


def _mark(value: str) -> str:
    """First 4 chars of the secret + redaction marker."""
    return value[:4] + REDACTED_MARK


def _kv_repl(m: re.Match) -> str:
    prefix = m.group(1) + m.group(2) + m.group(1) + m.group(3)
    value = m.group(4)
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        quote = value[0]
        return prefix + quote + _mark(value[1:-1]) + quote
    return prefix + _mark(value)


def _shannon_entropy(s: str) -> float:
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def _looks_like_path(token: str) -> bool:
    """Heuristic carve-out for filesystem paths among '/'-bearing candidates.

    Absolute paths are always paths. A relative pure-path form
    (``seg/seg/...``) counts as a path when it looks like a real one: some
    segment has an extension dot, or every segment is lowercase. A
    slash-separated secret (``aB3/dE4/...``) matches neither and stays a
    redaction candidate.
    """
    if token.startswith("/"):
        return True
    if not _PURE_PATH_RE.fullmatch(token):
        return False
    segments = token.split("/")
    return any("." in seg for seg in segments) or all(
        seg == seg.lower() for seg in segments
    )


def _entropy_repl(m: re.Match) -> str:
    token = m.group(0)
    core = token.replace("-", "").replace("/", "")
    if core.isdigit():  # long numbers (timestamps, counters) are not secrets
        return token
    if "/" in token and _looks_like_path(token):
        return token
    if "-" in token or "/" in token:
        # Separator-bearing candidates: kebab-case identifiers and natural
        # phrases carry no digit+letter mix; run ids / UUIDs are known shapes.
        if not (
            any(c.isdigit() for c in core) and any(c.isalpha() for c in core)
        ):
            return token
        if _RUN_ID_LIKE_RE.fullmatch(token) or _UUID_RE.fullmatch(token):
            return token
    if _shannon_entropy(token) >= _ENTROPY_THRESHOLD:
        return _mark(token)
    return token


def redact_text(text: str) -> str:
    """Redact secrets in free text; idempotent on already-redacted text."""
    text = _PEM_RE.sub(lambda m: _mark(m.group(0)), text)
    text = _KV_RE.sub(_kv_repl, text)
    text = _AWS_KEY_RE.sub(lambda m: _mark(m.group(0)), text)
    text = _HIGH_ENTROPY_RE.sub(_entropy_repl, text)
    return text


def _is_sensitive_key(key: str) -> bool:
    """True for a dict key naming a secret (quotes stripped, case-folded)."""
    return key.strip("\"'").lower() in _SENSITIVE_KEYS


def redact_obj(obj: Any) -> Any:
    """Recursively redact every string field of a JSON-like object.

    String keys are redacted like values (S07). A string value under a
    sensitive key (``password``/``token``/... — see ``SENSITIVE_KEY_NAMES``)
    is wholly replaced regardless of length or shape (COR-03).
    """
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, Mapping):
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            new_key = redact_text(k) if isinstance(k, str) else k
            if isinstance(k, str) and _is_sensitive_key(k) and isinstance(v, str):
                out[new_key] = v if v.endswith(REDACTED_MARK) else _mark(v)
            else:
                out[new_key] = redact_obj(v)
        return out
    if isinstance(obj, (list, tuple)):
        return [redact_obj(v) for v in obj]
    return obj


def estimate_cost_usd(usage: Mapping[str, Any]) -> float | None:
    """``inputTokens``/``outputTokens`` priced at :data:`PRICE_PER_MTOK`.

    Returns ``None`` when neither token field is a number (COR-05: the
    estimate is omitted rather than fabricated).
    """

    def _num(key: str) -> float | None:
        value = usage.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
        return None

    inp, out = _num("inputTokens"), _num("outputTokens")
    if inp is None and out is None:
        return None
    return (inp or 0.0) * PRICE_PER_MTOK["input"] / 1e6 + (
        out or 0.0
    ) * PRICE_PER_MTOK["output"] / 1e6


# ----------------------------------------------------------------------- run id


def _generate_run_id() -> str:
    """``<UTC timestamp>-<pid>-<4 random chars>``, e.g. 20261203T101530Z-123-ab9x."""
    ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    rand = "".join(secrets.choice(_RUN_ID_ALPHABET) for _ in range(4))
    return f"{ts}-{os.getpid()}-{rand}"


# --------------------------------------------------------------------- RunStore


class RunStore:
    """Owns one run directory and its artifacts.

    The only success point of a run is the atomic placement of ``report.json``
    via :meth:`commit`. Everything else is a work artifact.
    """

    def __init__(
        self,
        base_dir: str | os.PathLike = "runs",
        schema_path: str | os.PathLike = DEFAULT_SCHEMA_PATH,
    ) -> None:
        self.base_dir = Path(base_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.schema_path = Path(schema_path)
        self.run_id, self.run_dir = self._create_run_dir()

    # -- paths -----------------------------------------------------------------

    @property
    def findings_work_path(self) -> Path:
        return self.run_dir / "findings.work.jsonl"

    @property
    def events_path(self) -> Path:
        return self.run_dir / "events.jsonl"

    @property
    def report_json_path(self) -> Path:
        return self.run_dir / "report.json"

    @property
    def report_md_path(self) -> Path:
        return self.run_dir / "report.md"

    # -- run directory ----------------------------------------------------------

    def _create_run_dir(self) -> tuple[str, Path]:
        """Exclusively create a run dir; on id collision retry with a new id."""
        for _ in range(_MAX_MKDIR_RETRIES):
            run_id = _generate_run_id()
            run_dir = self.base_dir / run_id
            try:
                os.mkdir(run_dir)  # exclusive: never reuses/touches an existing run
            except FileExistsError:
                continue
            return run_id, run_dir
        raise RunStoreError(
            f"could not create a unique run directory under {self.base_dir} "
            f"after {_MAX_MKDIR_RETRIES} attempts"
        )

    # -- work artifacts ----------------------------------------------------------

    def append_finding(self, finding: Mapping[str, Any]) -> None:
        """Append one finding to findings.work.jsonl, flush + fsync (REQ-06(3)).

        Redacted *before* hitting disk (S05): the work artifact must never
        carry full secret originals either.
        """
        self._append_jsonl(self.findings_work_path, redact_obj(dict(finding)))

    def log_event(self, event: Mapping[str, Any]) -> None:
        """Append one event line to events.jsonl, redacted before hitting disk."""
        evt = dict(event)
        evt.setdefault("ts", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        self._append_jsonl(self.events_path, redact_obj(evt))

    @staticmethod
    def _append_jsonl(path: Path, obj: Any) -> None:
        line = json.dumps(obj, ensure_ascii=False)
        with open(path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
            f.flush()
            os.fsync(f.fileno())

    # -- commit sequence ----------------------------------------------------------

    def commit(
        self,
        *,
        target: str,
        findings: Sequence[Mapping[str, Any]],
        config: Mapping[str, Any] | None = None,
        usage: Mapping[str, Any] | None = None,
        elapsed_s: float | None = None,
        budget: Mapping[str, float] | None = None,
    ) -> Path:
        """Assemble -> settle budget -> redact -> validate -> md -> atomic json.

        Returns the path of the placed ``report.json``. Raises
        :class:`BudgetExceededError` or :class:`ReportValidationError` (or any
        I/O error) *before* placement — in which case the run is incomplete and
        work artifacts are left untouched.
        """
        # 1. Assemble the report object (top-level contract fields).
        report: dict[str, Any] = {
            "target": target,
            "run_id": self.run_id,
            "findings": [dict(f) for f in findings],
        }
        if config is not None:
            report["config"] = dict(config)
        if usage is not None:
            usage_dict = dict(usage)
            cost = estimate_cost_usd(usage_dict)
            if cost is not None:  # COR-05: omitted when no token fields exist
                usage_dict["estimated_cost_usd"] = cost
            report["usage"] = usage_dict
        if elapsed_s is not None:
            report["elapsed_s"] = elapsed_s

        # 2. Budget settlement: caller passes cumulative usage and limits.
        try:
            self._settle_budget(usage, budget)
        except BudgetExceededError as exc:
            self.log_event(
                {"type": "rejected", "reason": "budget_exceeded", "detail": str(exc)}
            )
            raise

        # 3. Redact every string field, report-level metadata included.
        report = redact_obj(report)

        # 4. Schema validation against the external contract (INV-3).
        self._validate(report)

        # 5. report.md first, so "json present without md" is impossible.
        self.report_md_path.write_text(
            redact_text(self._render_markdown(report)), encoding="utf-8"
        )

        # 6. Atomic placement of report.json — the single success point.
        tmp_path = self.run_dir / "report.json.tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        # Logged before the rename: after placement no step may fail.
        self.log_event({"type": "persisted", "path": str(self.report_json_path)})
        os.rename(tmp_path, self.report_json_path)
        return self.report_json_path

    @staticmethod
    def _settle_budget(
        usage: Mapping[str, Any] | None, budget: Mapping[str, float] | None
    ) -> None:
        if not budget:
            return
        usage = usage or {}
        exceeded = {
            key: {"used": usage[key], "limit": limit}
            for key, limit in budget.items()
            if limit is not None
            and isinstance(usage.get(key), (int, float))
            and usage[key] > limit
        }
        if exceeded:
            raise BudgetExceededError(f"budget exceeded: {exceeded}")

    def _validate(self, report: Mapping[str, Any]) -> None:
        import jsonschema  # dev/runtime optional import kept local

        schema = json.loads(self.schema_path.read_text(encoding="utf-8"))
        validator = jsonschema.Draft202012Validator(schema)
        errors = sorted(
            validator.iter_errors(report), key=lambda e: list(e.absolute_path)
        )
        if errors:
            detail = "; ".join(
                f"{'/'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message}"
                for e in errors
            )
            self.log_event(
                {
                    "type": "rejected",
                    "reason": "schema_validation_failed",
                    "detail": detail,
                }
            )
            raise ReportValidationError(detail)

    @staticmethod
    def _render_markdown(report: Mapping[str, Any]) -> str:
        lines = [
            "# Security Review Report",
            "",
            f"- target: {report['target']}",
            f"- run_id: {report['run_id']}",
        ]
        if "elapsed_s" in report:
            lines.append(f"- elapsed_s: {report['elapsed_s']}")
        usage = report.get("usage") or {}
        if usage:
            lines += ["", "## Usage", ""]
            lines += [f"- {k}: {v}" for k, v in usage.items()]
        config = report.get("config") or {}
        if config:
            lines += ["", "## Config", "", f"```json\n{json.dumps(config, ensure_ascii=False, indent=2)}\n```"]
        findings = report.get("findings", [])
        lines += ["", f"## Findings ({len(findings)})"]
        for f in findings:
            sink = f.get("sink") or {}
            loc = sink.get("file", "")
            if sink.get("function"):
                loc += f" {sink['function']}"
            if sink.get("line"):
                loc += f":{sink['line']}"
            lines += [
                "",
                f"### [{f.get('severity')}] {f.get('title')} ({f.get('id')})",
                "",
                f"- cwe: {f.get('cwe')} | category: {f.get('category')}"
                + (f" | confidence: {f['confidence']}" if f.get("confidence") else ""),
                f"- sink: {loc}",
            ]
            for key in ("trigger", "rationale", "fix_suggestion", "requirement_ref"):
                if f.get(key):
                    lines.append(f"- {key}: {f[key]}")
        return "\n".join(lines) + "\n"
