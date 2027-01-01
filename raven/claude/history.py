"""The conversation of a run as it goes over the wire: saved after every step, resumed, shortened.

The API ties each thinking block to everything before it, so the list only ever grows. The one exception is
``shorten``: it starts a new list from records and drops the thinking of the turns it keeps.

Saved state says which call was running. After a crash that call has an unknown end, and nothing here or in the
agent runs it again.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

STATE_FILE = "state.json"
VERSION = 1
SHORTEN_AT = 120_000        # tokens in the context; below that, rereading the cache is cheaper than a new start
KEEP_CHARS = 60_000         # of the newest turns


def wire(block: Any) -> dict:
    """A content block of the SDK (or a plain object) as the JSON that came over the wire, unknown fields included."""
    if isinstance(block, dict):
        return block
    if hasattr(block, "to_dict"):
        return block.to_dict(mode="json")
    return {k: wire(v) if hasattr(v, "__dict__") else v for k, v in vars(block).items()}


def append_user(messages: List[dict], blocks: List[dict]) -> None:
    """Add to the user turn that is not answered yet, or begin one."""
    if messages and messages[-1]["role"] == "user":
        messages[-1]["content"].extend(blocks)
    else:
        messages.append({"role": "user", "content": list(blocks)})


def text_block(text: str) -> dict:
    return {"type": "text", "text": text}


def result_block(call_id: str, text: str, error: bool = False) -> dict:
    return {"type": "tool_result", "tool_use_id": call_id, "content": text, "is_error": error}


def open_calls(messages: List[dict]) -> List[dict]:
    """The tool calls of the last answer that have no result yet."""
    if not messages or messages[-1]["role"] != "assistant":
        return []
    return [b for b in messages[-1]["content"] if b.get("type") == "tool_use"]


def _without_thinking(message: dict) -> dict:
    if message["role"] != "assistant":
        return message
    kept = [b for b in message["content"] if b.get("type") not in ("thinking", "redacted_thinking")]
    return {**message, "content": kept if any(b.get("type") != "fallback" for b in kept) else [text_block("(no text)")]}


def without_thinking(messages: List[dict]) -> List[dict]:
    return [_without_thinking(m) for m in messages]


def shorten(messages: List[dict], opening: List[dict], overview: str) -> Optional[List[dict]]:
    """A new conversation: the opening, ``overview`` in place of the old turns, and the newest turns word for word
    (at least one) without their thinking. None when there is nothing old to drop. Call it only with every tool call answered."""
    cuts = [i for i in range(2, len(messages)) if messages[i]["role"] == "assistant" and messages[i - 1]["role"] == "user"]
    if not cuts:
        return None
    tail = without_thinking(messages)
    start = next((i for i in cuts if len(json.dumps(tail[i:])) <= KEEP_CHARS), cuts[-1])
    return [{"role": "user", "content": [*opening, text_block(overview)]}, *tail[start:]]


def save(rundir: Path, state: Dict[str, Any]) -> None:
    """Replace the saved state in one step; readable by the owner only."""
    from ..sec_ai.agent import _write_nofollow
    _write_nofollow(rundir, STATE_FILE + ".tmp", json.dumps({"version": VERSION, **state}))
    fd = os.open(rundir / (STATE_FILE + ".tmp"), os.O_RDWR)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(rundir / (STATE_FILE + ".tmp"), rundir / STATE_FILE)


def load(rundir: Path) -> Optional[Dict[str, Any]]:
    try:
        state = json.loads((rundir / STATE_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    ok = isinstance(state, dict) and state.get("version") == VERSION and isinstance(state.get("messages"), list) and state["messages"]
    return state if ok else None


class RunLock:
    """Held by the one process that works on a run folder; the system frees it when that process dies.
    (``raven.engine.workspace_lock`` does the same but needs the network packages.)"""

    def __init__(self, rundir: Path):
        self._file = open(rundir / ".lock", "a+b")
        try:
            if os.name == "nt":
                import msvcrt
                self._file.seek(0)
                msvcrt.locking(self._file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self._file.close()
            raise ValueError("this run is active in another RAVEN process") from None

    def release(self) -> None:
        self._file.close()


def interrupted_results(messages: List[dict], results: List[dict], started: Optional[str], say=str) -> Tuple[List[dict], Optional[dict]]:
    """Results for every open call of an interrupted turn, and the call whose end is unknown. None of them is run."""
    have, out, unknown = {r["tool_use_id"]: r for r in results}, [], None
    for call in open_calls(messages):
        if call["id"] in have:
            out.append(have[call["id"]])
        elif call["id"] == started:
            unknown = call
            out.append(result_block(call["id"], say("INTERRUPTED: RAVEN stopped while this call was running. It is unknown whether it took "
                                                    "effect. It was not repeated. Check the state with a reading call before you go on."), True))
        else:
            out.append(result_block(call["id"], say("not run: the run was interrupted before this call. Ask again if it is still needed."), True))
    return out, unknown
