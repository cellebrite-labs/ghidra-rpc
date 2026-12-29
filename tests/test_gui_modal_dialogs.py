"""Unit tests for GUI-mode calls not blocking on Ghidra's modal dialogs.

Each left the daemon stuck until someone clicked a dialog on the desktop.  The
first two reproduce on Ghidra 12.0.4, 12.1 and 12.2; the third dialog was seen on
12.1, and its initializer fails the same way on 12.0.4 and 12.2.

* ``GuiContext.load_binary`` opens the imported program in CodeBrowser, which
  shows a modal "Analyze now?" dialog on the Swing thread for an unanalyzed
  program.  The fix flags the program with
  ``GhidraProgramUtilities.markProgramNotToAskToAnalyze`` before it is saved
  and opened; the tests check the flag is set, *before* the tool opens it.
* Every ``load`` launches its own CodeBrowser; closing the project with more
  than one changed instance makes Ghidra ask "Save Tool Changes?".  ``close``
  marks such duplicate instances unchanged before requesting the shutdown.
* A fresh CodeBrowser enables PyGhidraPlugin, whose Python initializer raises
  when pyghidra is too old for the Ghidra install; Ghidra shows the failure in a
  modal.  ``_guard_pyghidra_plugin`` turns it into a log warning.

Ghidra classes are faked (no Ghidra needed).
"""

import importlib
import logging
import sys
import threading
import types

import pytest

from ghidra_rpc.server import context
from ghidra_rpc.server.context import (
    GuiContext,
    _clear_duplicate_tool_changes,
    _suppress_analyze_prompt,
)


def _install_fake_modules(monkeypatch, mods: dict[str, dict]):
    """Register fake module chains, e.g. {"ghidra.util.task": {"TaskMonitor": ...}}."""
    for dotted, attrs in mods.items():
        parts = dotted.split(".")
        for i in range(1, len(parts) + 1):
            name = ".".join(parts[:i])
            if name not in sys.modules or name in mods:
                monkeypatch.setitem(sys.modules, name, types.ModuleType(name))
        for attr, value in attrs.items():
            setattr(sys.modules[dotted], attr, value)


class TestSuppressAnalyzePrompt:
    def test_marks_program_not_to_ask(self, monkeypatch):
        marked = []
        utils = types.SimpleNamespace(markProgramNotToAskToAnalyze=marked.append)
        _install_fake_modules(
            monkeypatch, {"ghidra.program.util": {"GhidraProgramUtilities": utils}}
        )
        program = object()

        _suppress_analyze_prompt(program)

        assert marked == [program]

    def test_noop_when_ghidra_lacks_the_method(self, monkeypatch):
        _install_fake_modules(
            monkeypatch,
            {"ghidra.program.util": {"GhidraProgramUtilities": types.SimpleNamespace()}},
        )

        _suppress_analyze_prompt(object())  # must not raise


class TestLoadBinary:
    @pytest.fixture
    def load(self, monkeypatch, tmp_path):
        """load(**kwargs) -> (ctx, key, events, program), on a fake import."""
        events = []
        program = object()

        class _Loaded:
            def getDomainObject(self):
                return program

            def save(self, monitor):
                events.append("save")
                return "domain-file"

        class _Results:
            def getPrimary(self):
                return _Loaded()

            def close(self):
                events.append("close")

        class _Builder:
            def __getattr__(self, name):
                if name == "load":
                    return lambda: _Results()
                return lambda *a, **kw: self

        utils = types.SimpleNamespace(
            markProgramNotToAskToAnalyze=lambda p: events.append(("mark", p))
        )
        _install_fake_modules(
            monkeypatch,
            {
                "ghidra.program.util": {"GhidraProgramUtilities": utils},
                "ghidra.app.util.importer": {
                    "ProgramLoader": types.SimpleNamespace(builder=_Builder)
                },
                "ghidra.util.task": {"TaskMonitor": types.SimpleNamespace(DUMMY=object())},
                "java.io": {"File": lambda p: p},
                "java.util": {"List": types.SimpleNamespace(of=lambda *a: list(a))},
            },
        )

        binary = tmp_path / "prog.bin"
        binary.write_bytes(b"\x7fELF-not-really")

        ctx = GuiContext.__new__(GuiContext)
        ctx.programs = {}
        ctx._programs_lock = threading.RLock()
        tool_services = types.SimpleNamespace(
            launchDefaultTool=lambda files: events.append("launch")
        )
        ctx.project = types.SimpleNamespace(getToolServices=lambda: tool_services)

        def fake_refresh():
            # Pretend CodeBrowser opened the program so load_binary stops waiting.
            ctx.programs[expected_key] = types.SimpleNamespace(
                analysis_complete=False, program="program",
                decompiler_pool=types.SimpleNamespace(invalidate_all=lambda: None))

        ctx.refresh_programs = fake_refresh
        from ghidra_rpc.server.context import _gen_unique_bin_name

        expected_key = f"/{_gen_unique_bin_name(binary)}"

        def load(**kwargs):
            key = ctx.load_binary(str(binary), **kwargs)
            assert key == expected_key
            return ctx, key, events, program

        ctx.run_on_swing = lambda fn, *args: fn(*args)
        ctx.save_program = lambda pi: events.append("save-program")
        return load

    def test_prompt_suppressed_before_save_and_tool_launch(self, load):
        _, _, events, program = load(analyze=False)
        assert events == [("mark", program), "save", "close", "launch"]

    @pytest.mark.parametrize("completed", [True, False])
    def test_analysis_results_are_saved(self, load, monkeypatch, completed):
        """Also when a timeout cut analysis short; only a complete run marks
        the program analyzed."""
        seen = []
        monkeypatch.setattr(context, "_run_analysis",
                            lambda program, **kw: seen.append(kw) or completed)
        monkeypatch.setattr(context, "_mark_analyzed", lambda program: seen.append("mark-analyzed"))
        ctx, key, events, _ = load(analysis_timeout=5)
        assert seen == [{"timeout": 5, "restrict": None}] + ["mark-analyzed"] * completed
        assert ctx.programs[key].analysis_complete is completed
        assert events[-2:] == ["launch", "save-program"]


class _FakeTool:
    def __init__(self, template: str):
        self.template = template
        self.changed = True

    def getToolName(self):
        return self.template

    def setConfigChanged(self, changed):
        self.changed = changed


class TestClearDuplicateToolChanges:
    def test_clears_every_instance_when_a_template_runs_twice(self):
        a, b = _FakeTool("CodeBrowser"), _FakeTool("CodeBrowser")

        _clear_duplicate_tool_changes([a, b])

        assert (a.changed, b.changed) == (False, False)

    def test_single_instance_left_for_ghidra_to_save_silently(self):
        only = _FakeTool("CodeBrowser")

        _clear_duplicate_tool_changes([only])

        assert only.changed is True

    def test_only_duplicated_templates_are_cleared(self):
        cb1, cb2 = _FakeTool("CodeBrowser"), _FakeTool("CodeBrowser")
        other = _FakeTool("VersionTracking")

        _clear_duplicate_tool_changes([cb1, other, cb2])

        assert (cb1.changed, cb2.changed, other.changed) == (False, False, True)

    def test_no_tools(self):
        _clear_duplicate_tool_changes([])  # must not raise


class TestCloseClearsToolPrompts:
    def test_tool_flags_cleared_before_shutdown_requested(self, monkeypatch):
        events = []
        tools = [_FakeTool("CodeBrowser"), _FakeTool("CodeBrowser")]
        for t in tools:
            t.setConfigChanged = lambda changed, t=t: events.append(("clear", t))

        project = types.SimpleNamespace(
            getToolServices=lambda: types.SimpleNamespace(getRunningTools=lambda: tools)
        )
        app_info = types.SimpleNamespace(getActiveProject=lambda: project)
        _install_fake_modules(
            monkeypatch, {"ghidra.framework.main": {"AppInfo": app_info}}
        )

        ctx = GuiContext.__new__(GuiContext)
        ctx.programs = {}
        ctx._own_programs = {}
        ctx._programs_lock = threading.RLock()
        ctx.project = project
        ctx.run_on_swing = lambda fn: fn()
        ctx.launcher = types.SimpleNamespace(
            request_shutdown=lambda: events.append("shutdown")
        )

        ctx.close()

        assert events == [("clear", tools[0]), ("clear", tools[1]), "shutdown"]

    def test_failure_clearing_flags_does_not_block_shutdown(self, monkeypatch):
        events = []
        _install_fake_modules(
            monkeypatch,
            {"ghidra.framework.main": {"AppInfo": types.SimpleNamespace()}},
        )
        ctx = GuiContext.__new__(GuiContext)
        ctx.programs = {}
        ctx._own_programs = {}
        ctx._programs_lock = threading.RLock()
        ctx.project = None
        ctx.run_on_swing = lambda fn: fn()  # AppInfo has no getActiveProject -> raises
        ctx.launcher = types.SimpleNamespace(
            request_shutdown=lambda: events.append("shutdown")
        )

        ctx.close()

        assert events == ["shutdown"]


class _FakeConsumer(type):
    """Stands in for java.util.function.Consumer: ``Consumer @ fn`` is just fn."""

    def __matmul__(cls, fn):
        return fn


class Consumer(metaclass=_FakeConsumer):
    pass


@pytest.fixture
def gui_launcher(monkeypatch):
    """``_gui_launcher`` imported against a fake pyghidra (CI doesn't install it)."""
    _install_fake_modules(
        monkeypatch,
        {
            "pyghidra": {},
            "pyghidra.launcher": {
                "PyGhidraLauncher": type("PyGhidraLauncher", (), {}),
                "_PyGhidraStdOut": lambda stream: stream,
            },
        },
    )
    sys.modules["pyghidra"].__version__ = "2.2.1"
    name = "ghidra_rpc.server._gui_launcher"
    monkeypatch.delitem(sys.modules, name, raising=False)
    module = importlib.import_module(name)
    yield module
    sys.modules.pop(name, None)


def _fake_pyghidra_plugin(monkeypatch, initializer):
    """Install a fake PyGhidraPlugin; returns the dict holding its initializer."""
    state = {"initializer": initializer}
    field = types.SimpleNamespace(
        setAccessible=lambda flag: None,
        get=lambda obj: state["initializer"],
        set=lambda obj, value: state.update(initializer=value),
    )
    plugin_class = types.SimpleNamespace(
        class_=types.SimpleNamespace(getDeclaredField=lambda name: field)
    )
    _install_fake_modules(
        monkeypatch,
        {
            "ghidra.pyghidra": {"PyGhidraPlugin": plugin_class},
            "java.util.function": {"Consumer": Consumer},
        },
    )
    return state


def _fake_install(tmp_path, wheel: str | None):
    dist = tmp_path / "Ghidra" / "Features" / "PyGhidra" / "pypkg" / "dist"
    dist.mkdir(parents=True)
    (dist / "jpype1-1.5.2-cp313-cp313-win_amd64.whl").touch()
    if wheel:
        (dist / wheel).touch()
    return tmp_path


class TestGuardPyGhidraPlugin:
    def test_failing_initializer_is_logged_not_raised(self, gui_launcher, monkeypatch, tmp_path, caplog):
        def broken(plugin):
            raise TypeError("No matching overloads found")

        state = _fake_pyghidra_plugin(monkeypatch, broken)
        install = _fake_install(tmp_path, "pyghidra-3.1.0-py3-none-any.whl")

        gui_launcher._guard_pyghidra_plugin(install)
        with caplog.at_level(logging.WARNING):
            state["initializer"]("plugin")  # must not raise

        assert "with pyghidra 2.2.1" in caplog.text
        assert "pyghidra==3.1.0" in caplog.text
        assert "No matching overloads found" in caplog.text

    def test_working_initializer_still_runs(self, gui_launcher, monkeypatch, tmp_path, caplog):
        seen = []
        state = _fake_pyghidra_plugin(monkeypatch, seen.append)

        gui_launcher._guard_pyghidra_plugin(tmp_path)
        state["initializer"]("plugin")

        assert seen == ["plugin"]
        assert caplog.text == ""

    def test_java_consumer_initializer(self, gui_launcher, monkeypatch, tmp_path):
        seen = []
        state = _fake_pyghidra_plugin(
            monkeypatch, types.SimpleNamespace(accept=seen.append)
        )

        gui_launcher._guard_pyghidra_plugin(tmp_path)
        state["initializer"]("plugin")

        assert seen == ["plugin"]

    def test_no_initializer_registered(self, gui_launcher, monkeypatch, tmp_path):
        state = _fake_pyghidra_plugin(monkeypatch, None)

        gui_launcher._guard_pyghidra_plugin(tmp_path)

        assert state["initializer"] is None

    def test_bundled_version(self, gui_launcher, tmp_path):
        assert gui_launcher._bundled_pyghidra_version(tmp_path) is None
        install = _fake_install(tmp_path, "pyghidra-3.2.0-py3-none-any.whl")
        assert gui_launcher._bundled_pyghidra_version(install) == "3.2.0"


class TestLaunchGuardsBeforeGhidraStarts:
    @pytest.mark.parametrize("guard_fails", [False, True])
    def test_order_and_failure_tolerance(self, gui_launcher, monkeypatch, tmp_path, guard_fails):
        events = []

        class _Thread:
            def __init__(self, target):
                self.target = target

            def start(self):
                self.target()

        runtime = types.SimpleNamespace(addShutdownHook=lambda t: None)
        _install_fake_modules(
            monkeypatch,
            {
                "ghidra": {
                    "Ghidra": types.SimpleNamespace(main=lambda a: events.append("main"))
                },
                "java.lang": {
                    "Runtime": types.SimpleNamespace(getRuntime=lambda: runtime),
                    "Thread": _Thread,
                },
            },
        )

        def guard(install_dir):
            events.append(("guard", install_dir))
            if guard_fails:
                raise RuntimeError("no such field")

        monkeypatch.setattr(gui_launcher, "_guard_pyghidra_plugin", guard)
        monkeypatch.setattr(gui_launcher.sys, "platform", "linux")
        launcher = gui_launcher.GuiRpcLauncher.__new__(gui_launcher.GuiRpcLauncher)
        launcher.install_dir = tmp_path
        launcher.project_gpr_path = tmp_path / "p.gpr"
        launcher.args = []
        launcher._is_exiting = threading.Event()

        launcher._launch()

        assert events == [("guard", tmp_path), "main"]
