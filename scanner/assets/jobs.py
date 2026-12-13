"""Single-flight background jobs for long inventory work (rematch, KB rescoring, NVD refresh).

A job runs in a worker thread, started as an asyncio task whose reference is kept here (so it is not garbage
collected) and removed when it finishes. Starting a job whose name is already running does nothing and says so,
so a double click, the scheduler and an API call never run the same pass twice, and none of them blocks the event
loop or the scheduler loop.
"""
import asyncio
import logging
from datetime import datetime
from typing import Any, Callable, Dict

logger = logging.getLogger(__name__)

_tasks: Dict[str, "asyncio.Task"] = {}
_status: Dict[str, Dict[str, Any]] = {}


def is_running(name: str) -> bool:
    t = _tasks.get(name)
    return t is not None and not t.done()


def status(name: str) -> Dict[str, Any]:
    return dict(_status.get(name) or {"running": False})


def start(name: str, fn: Callable[..., Any], *args, **kwargs) -> bool:
    """Start `fn(*args, **kwargs)` in a worker thread unless a job of this name runs. Needs a running event loop.
    Returns True when started, False when it was already running."""
    if is_running(name):
        return False

    _status[name] = {"running": True, "started": datetime.utcnow().isoformat() + "Z"}   # visible at once (the 202 body)

    async def _run():
        try:
            res = await asyncio.to_thread(fn, *args, **kwargs)
            _status[name] = {**_status[name], "running": False, "result": res,
                             "finished": datetime.utcnow().isoformat() + "Z"}
        except Exception as e:                       # never let a job kill the loop; the message carries no secrets
            logger.exception("[jobs] %s failed", name)
            _status[name] = {**_status[name], "running": False, "error": type(e).__name__,
                             "finished": datetime.utcnow().isoformat() + "Z"}

    task = asyncio.get_running_loop().create_task(_run())
    _tasks[name] = task
    task.add_done_callback(lambda t, n=name: _tasks.pop(n, None) if _tasks.get(n) is t else None)
    return True
