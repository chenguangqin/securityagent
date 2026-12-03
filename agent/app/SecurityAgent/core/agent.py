"""Agent construction for the security review run (TASK-005).

:func:`build_agent` wires one reviewing Agent out of the already-landed parts
(shared by the CLI and the AgentCore entrypoint, REQ-12):

- the sandboxed read-only tools (:func:`core.tools.create_strands_tools`),
  with denial events recorded through :meth:`RunStore.log_event`;
- :class:`core.findings.PersistHooks`, persisting ```finding blocks per model
  call;
- :class:`BudgetHook`, enforcing the cumulative token budget at each
  ``BeforeModelCallEvent`` via ``agent.event_loop_metrics.accumulated_usage``.
  Accepted lag-by-one semantics (spike S-3 (1)): a call's usage is only
  visible before the *next* call, so at most one extra call runs past the
  limit — and the final response of a run has no subsequent Before hook at
  all, in which case the overrun is settled by the budget-settlement step of
  :meth:`RunStore.commit` instead;
- the review prompt ``core/prompts/review_v1.md``; its version tag is exposed
  on the returned :class:`BuiltAgent` (``.prompt_version`` / ``.config``) for
  the run config (REQ-04 / NFR-02).

A :class:`BudgetExceeded` raised inside the hook terminates the agent loop
but reaches the caller wrapped in strands' ``EventLoopException``; unwrap via
``exc.original_exception`` to identify it (spike S-3 (2)).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

from strands import Agent
from strands.hooks import BeforeModelCallEvent, HookProvider, HookRegistry
from strands.models import Model

from .findings import PersistHooks
from .runstore import BudgetExceededError, RunStore
from .tools import create_strands_tools

__all__ = [
    "REVIEW_PROMPT_PATH",
    "REVIEW_PROMPT_VERSION",
    "BudgetExceeded",
    "BudgetHook",
    "BuiltAgent",
    "build_agent",
    "load_review_prompt",
]

#: Version tag of the review prompt; recorded in the run config.
REVIEW_PROMPT_VERSION = "review_v1"

#: Prompt file location: core/prompts/<version>.md
REVIEW_PROMPT_PATH = (
    Path(__file__).resolve().parent / "prompts" / f"{REVIEW_PROMPT_VERSION}.md"
)


class BudgetExceeded(BudgetExceededError):
    """Cumulative totalTokens passed token_limit; raised inside the loop.

    Subclasses :class:`core.runstore.BudgetExceededError` so callers can treat
    the in-loop (hook) and at-commit (settlement) overruns uniformly. When
    raised from the hook it reaches the caller wrapped in strands'
    ``EventLoopException``; identify it via ``exc.original_exception``.
    """


def load_review_prompt() -> str:
    """Text of the current review prompt (``REVIEW_PROMPT_VERSION``)."""
    return REVIEW_PROMPT_PATH.read_text(encoding="utf-8")


class _RunStoreRecorder:
    """Adapts :meth:`RunStore.log_event` to the tools' EventRecorder protocol."""

    def __init__(self, run_store: RunStore) -> None:
        self._run_store = run_store

    def record(self, event: Mapping[str, Any]) -> None:
        self._run_store.log_event(dict(event))


class BudgetHook(HookProvider):
    """Stop the loop once cumulative totalTokens exceed the limit.

    Checks ``agent.event_loop_metrics.accumulated_usage`` at every
    ``BeforeModelCallEvent``. At that moment the accumulated usage covers all
    *finished* calls (lag-by-one, spike S-3 (1)); when it already exceeds
    ``token_limit`` the hook raises :class:`BudgetExceeded`, which terminates
    the loop before the next model call is issued. The run's final response
    has no subsequent Before hook — that overrun is caught by
    :meth:`RunStore.commit`'s budget settlement.

    ``token_limit=None`` disables the check.
    """

    def __init__(
        self, token_limit: Optional[int], run_store: Optional[RunStore] = None
    ) -> None:
        self.token_limit = token_limit
        self._run_store = run_store

    def register_hooks(self, registry: HookRegistry, **kwargs: Any) -> None:
        registry.add_callback(BeforeModelCallEvent, self.on_before_model_call)

    def on_before_model_call(self, event: BeforeModelCallEvent) -> None:
        if self.token_limit is None:
            return
        usage = getattr(event.agent.event_loop_metrics, "accumulated_usage", None) or {}
        total = usage.get("totalTokens", 0) or 0
        if total <= self.token_limit:
            return
        if self._run_store is not None:
            self._run_store.log_event(
                {
                    "type": "budget_exceeded",
                    "total_tokens": total,
                    "token_limit": self.token_limit,
                }
            )
        raise BudgetExceeded(
            f"cumulative totalTokens {total} exceeds token_limit {self.token_limit}"
        )


@dataclass
class BuiltAgent:
    """A wired agent plus the metadata the run config needs (REQ-04)."""

    agent: Agent
    prompt_version: str
    model_id: str
    token_limit: Optional[int]
    model_params: dict[str, Any] = field(default_factory=dict)
    components: dict[str, Any] = field(default_factory=dict)

    @property
    def config(self) -> dict[str, Any]:
        """Run-config fragment: prompt version, model identifier + params,
        budget, and wired components (COR-05)."""
        return {
            "prompt_version": self.prompt_version,
            "model_id": self.model_id,
            "model_params": self.model_params,
            "token_limit": self.token_limit,
            "components": self.components,
        }


def build_agent(
    target_root: str | Path,
    run_store: RunStore,
    model: Optional[Model] = None,
    token_limit: Optional[int] = None,
    labels_root: (
        str | os.PathLike[str] | Iterable[str | os.PathLike[str]] | None
    ) = None,
) -> BuiltAgent:
    """Construct the reviewing agent over ``target_root``.

    Parameters
    ----------
    target_root:
        Root of the code under review; the sandbox tools are confined to it.
    run_store:
        Receives finding persistence, tool-denial events, and budget events.
    model:
        Injectable model stand-in (tests). Defaults to ``model.load.load_model()``
        — imported lazily so tests never touch Bedrock.
    token_limit:
        Cumulative totalTokens budget enforced by :class:`BudgetHook`
        (``None`` = unlimited).
    labels_root:
        Optional labels root(s) forwarded to the sandbox tools (S04: the eval
        runner passes the actual labels location). ``None`` keeps the tools'
        default (repo ``eval/labels``).
    """
    if model is None:
        from model.load import load_model  # lazy: never imported when injected

        model = load_model()

    tools = create_strands_tools(
        target_root,
        labels_root=labels_root,
        event_recorder=_RunStoreRecorder(run_store),
    )

    # BudgetHook registered first so its Before check runs before PersistHooks
    # logs a model_call event for a call that will never be issued.
    hooks = [BudgetHook(token_limit, run_store=run_store), PersistHooks(run_store)]
    agent = Agent(
        model=model,
        tools=tools,
        hooks=hooks,
        system_prompt=load_review_prompt(),
        callback_handler=None,
    )

    model_config = dict(model.get_config() or {})
    model_id = str(model_config.pop("model_id", "unknown"))
    components = {
        "tools": [
            getattr(t, "tool_name", getattr(t, "__name__", str(t))) for t in tools
        ],
        "hooks": [type(h).__name__ for h in hooks],
        "prompt": REVIEW_PROMPT_VERSION,
    }
    return BuiltAgent(
        agent=agent,
        prompt_version=REVIEW_PROMPT_VERSION,
        model_id=model_id,
        token_limit=token_limit,
        model_params=model_config,
        components=components,
    )
