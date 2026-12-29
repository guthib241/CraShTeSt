"""A run that is told to stop (Ctrl-C, SIGTERM) still writes its results from the conversations that finished."""
import signal
import threading
from concurrent.futures import ThreadPoolExecutor


class Terminated(KeyboardInterrupt):
    """SIGTERM, raised in the main thread like Ctrl-C."""


class StopSignal:
    """`with StopSignal() as stop:` ends the block on Ctrl-C or SIGTERM instead of ending the process: afterwards
    stop.reason is "SIGINT" or "SIGTERM" (None when the block ran to its end) and stop.exit_code is 130 or 143.
    One more signal is then ignored, so the results can be written (GitHub Actions sends SIGINT and SIGTERM a few
    seconds apart); the one after it acts as usual. Call restore() when the results are written."""
    reason, exit_code, _old = None, 0, None

    def _raise(self, *_):
        raise Terminated("SIGTERM")

    def _ignore_once(self, *_):
        self.restore()

    def _install(self, handlers):
        if threading.current_thread() is threading.main_thread():  # Python handles signals only there
            old = {s: signal.signal(s, h) for s, h in handlers.items()}
            self._old = {**old, **(self._old or {})}

    def restore(self):
        for s, h in (self._old or {}).items():
            signal.signal(s, h)
        self._old = None

    def __enter__(self):
        self._install({signal.SIGTERM: self._raise})
        return self

    def __exit__(self, kind, exc, tb):
        if kind is None or not issubclass(kind, KeyboardInterrupt):
            self.restore()
            return False
        self.reason, self.exit_code = ("SIGTERM", 143) if issubclass(kind, Terminated) else ("SIGINT", 130)
        self._install({signal.SIGTERM: self._ignore_once, signal.SIGINT: self._ignore_once})
        return True


def run_parallel(fn, items, workers):
    """[fn(x) for x in items] on `workers` threads. When one call fails the rest is cancelled and the calls in
    progress are finished first; on Ctrl-C or SIGTERM the exception comes at once, without waiting for them."""
    ex = ThreadPoolExecutor(workers)
    try:
        out = list(ex.map(fn, items))
    except BaseException as e:
        ex.shutdown(wait=not isinstance(e, KeyboardInterrupt), cancel_futures=True)
        raise
    ex.shutdown()
    return out
