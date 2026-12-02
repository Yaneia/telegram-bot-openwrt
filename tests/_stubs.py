"""
Install lightweight fallback stubs ONLY when optional runtime dependencies are absent
in a bare Python environment (e.g. local stdlib-only unittest runs without pip packages).
In CI (where requirements-lock.txt is installed), real third-party packages are used.
"""
import importlib.util
import sys
import types


def install_missing_stubs() -> None:
    if "requests" not in sys.modules and importlib.util.find_spec("requests") is None:
        class _DummySession:
            def __init__(self):
                self.verify = True
                self.headers = {}

            def mount(self, *args, **kwargs):
                pass

            def close(self):
                pass

        class _DummyAdapter:
            def __init__(self, *args, **kwargs):
                pass

        req_mod = types.ModuleType("requests")
        req_mod.Session = _DummySession
        req_mod.RequestException = Exception
        adapters_mod = types.ModuleType("requests.adapters")
        adapters_mod.HTTPAdapter = _DummyAdapter
        sys.modules["requests"] = req_mod
        sys.modules["requests.adapters"] = adapters_mod

    if "urllib3" not in sys.modules and importlib.util.find_spec("urllib3") is None:
        class _DummyRetry:
            def __init__(self, *args, **kwargs):
                self.total = kwargs.get("total", 0)
                self.connect = kwargs.get("connect", None)
                self.read = kwargs.get("read", None)
                self.status = kwargs.get("status", None)
                self.backoff_factor = kwargs.get("backoff_factor", 0)
                self.status_forcelist = kwargs.get("status_forcelist", ())
                self.allowed_methods = kwargs.get("allowed_methods", frozenset())

        u3 = types.ModuleType("urllib3")
        u3.exceptions = types.SimpleNamespace(InsecureRequestWarning=Warning)
        u3.disable_warnings = lambda *a, **kw: None
        u3_util = types.ModuleType("urllib3.util")
        u3_retry = types.ModuleType("urllib3.util.retry")
        u3_retry.Retry = _DummyRetry
        sys.modules["urllib3"] = u3
        sys.modules["urllib3.util"] = u3_util
        sys.modules["urllib3.util.retry"] = u3_retry

    if "wakeonlan" not in sys.modules and importlib.util.find_spec("wakeonlan") is None:
        wol = types.ModuleType("wakeonlan")
        wol.send_magic_packet = lambda *a, **kw: None
        sys.modules["wakeonlan"] = wol

    if "yaml" not in sys.modules and importlib.util.find_spec("yaml") is None:
        y_mod = types.ModuleType("yaml")
        y_mod.safe_load = lambda *_a, **_kw: {}
        sys.modules["yaml"] = y_mod
