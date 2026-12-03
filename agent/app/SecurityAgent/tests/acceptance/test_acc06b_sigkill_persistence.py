"""ACC-06b — 真子进程 + SIGKILL:第一轮成果在第二次模型调用发起前已落盘。

本质:发现的持久化(append+flush+fsync,core.findings.PersistHooks 在
AfterModelCallEvent 内完成)严格先于下一次模型调用的发起;因此在第二次
调用进行中 SIGKILL,第一轮的发现不丢,而 run 未完成(无 report.json)。

编排:

- 父测试在本地线程内起一个只绑 127.0.0.1 临时端口的 HTTP "turn 服务",
  按脚本喂子进程的替身模型:第 1 次请求返回「finding 块 + 工具调用」,
  第 2 次请求置事件通知父测试、然后挂起不答;
- 子进程跑 tests/acceptance/_acc06b_child.py(进程内调
  ``core.cli.main(argv, model_factory=HTTP替身)``);
- 父测试在替身收到**第二次**模型调用请求时 ``os.kill(child, SIGKILL)``;
- 父进程随后**重读磁盘**断言:findings.work.jsonl 含第一轮的发现、
  无 report.json / report.md;events.jsonl 的第二次 model_call 记录里
  ``findings_on_disk == 1``,直接见证持久化先于第二次调用发起。
"""

import json
import os
import signal
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from tests.acceptance._support import (
    finding_block,
    make_finding,
    read_jsonl,
    run_dirs,
)

#: SecurityAgent package root (contains core/ and tests/).
PKG_ROOT = Path(__file__).resolve().parents[2]
CHILD_SCRIPT = Path(__file__).resolve().parent / "_acc06b_child.py"


class _TurnServer(ThreadingHTTPServer):
    """Turn 服务:只绑 127.0.0.1 临时端口,测试结束即关闭。"""

    daemon_threads = True  # 关闭时不等被故意挂起的 handler 线程

    def __init__(self, first_turn):
        self.first_turn = first_turn
        self.state_lock = threading.Lock()
        self.call_count = 0
        self.second_call_event = threading.Event()  # 第二次请求已抵达
        self.release_event = threading.Event()  # 测试清理时放行挂起的 handler
        super().__init__(("127.0.0.1", 0), _TurnHandler)


class _TurnHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        server = self.server  # _TurnServer
        with server.state_lock:
            server.call_count += 1
            n = server.call_count
        if n == 1:
            self._respond(server.first_turn)
            return
        # 第二次(及之后)请求:先通知父测试,然后挂起不答——子进程停在
        # 模型调用里直到被 SIGKILL;release_event 只在测试清理时置位。
        server.second_call_event.set()
        server.release_event.wait(timeout=120)
        try:
            self._respond({"text": "", "tool": None, "usage": 0})
        except OSError:
            pass  # 子进程早已被 SIGKILL,连接多半已断

    def _respond(self, turn):
        body = json.dumps(turn).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # 静默,不污染 pytest 输出
        pass


def test_acc06b_sigkill_during_second_call_keeps_first_round(tmp_target, tmp_path):
    runs = tmp_path / "runs"
    f1 = make_finding("F-ROUND1", title="first round finding")
    first_turn = {
        # 第一轮响应:一个 finding 块 + 一次工具调用,使 agent 进入第二轮。
        "text": "第一轮:\n" + finding_block(f1) + "\n继续探查。",
        "tool": ["list_dir", {"path": "."}],
        "usage": 60,
    }

    server = _TurnServer(first_turn)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]

    child = subprocess.Popen(
        [
            sys.executable,
            str(CHILD_SCRIPT),
            "--url", f"http://127.0.0.1:{port}",
            "--target", str(tmp_target),
            "--runs-dir", str(runs),
        ],
        cwd=str(PKG_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        if not server.second_call_event.wait(timeout=60):
            child.kill()
            _, err = child.communicate(timeout=10)
            raise AssertionError(
                "child never issued the second model call; child stderr:\n"
                + err.decode("utf-8", "replace")
            )
        # 替身已收到第二次模型调用请求:此刻 SIGKILL 子进程。
        os.kill(child.pid, signal.SIGKILL)
        child.wait(timeout=30)
        assert child.returncode == -signal.SIGKILL
    finally:
        server.release_event.set()
        if child.poll() is None:  # pragma: no cover — 仅异常路径兜底
            child.kill()
        try:
            child.communicate(timeout=10)  # 排空并回收管道
        except Exception:  # pragma: no cover
            pass
        server.shutdown()
        server.server_close()

    # —— 父进程重读磁盘 ——
    dirs = run_dirs(runs)
    assert len(dirs) == 1
    run_dir = dirs[0]

    # 第一轮的发现已持久化(调用前已 append+flush+fsync),SIGKILL 不丢。
    assert read_jsonl(run_dir / "findings.work.jsonl") == [f1]

    # run 未完成:没有 report.json(也没有 report.md)。
    assert not (run_dir / "report.json").exists()
    assert not (run_dir / "report.md").exists()

    # events.jsonl 直接见证时序:第二次 model_call 记录时磁盘上已有 1 条发现,
    # 即持久化严格先于第二次调用的发起。
    events = read_jsonl(run_dir / "events.jsonl")
    second_calls = [
        e
        for e in events
        if e.get("type") == "model_call" and e.get("call_index") == 2
    ]
    assert second_calls, f"no model_call #2 event found in {events}"
    assert second_calls[0]["findings_on_disk"] == 1
