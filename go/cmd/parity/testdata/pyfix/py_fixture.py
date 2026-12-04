#!/usr/bin/env python3
"""HTTP 契约对拍的 Python 侧夹具（由 go/cmd/parity -contract 启动）。

为什么不用真跑起来的 atfieldd：对拍要能在任何机器上重复，不能依赖
root、真实进程表、真实网络连接或 ~/.atfield 的历史状态。这里用
**真实的 Core + 真实的 atfield.server 路由代码**，只把数据面换成固定
夹具：

  - data_dir 指向临时目录，结束即丢；
  - auth.enabled=false（本机单人模式），不生成初始口令文件；
  - 只用 2 条写死的事件做 store 底料，不启动任何采集器线程。

也就是说：路由、方法、状态码、序列化字段全部走生产代码；只有「本机
采到了什么」被固定住。这是对拍能复现的前提。

输出协议：第一行打印监听端口（flush），随后阻塞读 stdin；父进程关闭
管道即退出。
"""
from __future__ import annotations

import argparse
import os
import sys
import tempfile
import threading
import time


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--py-dir", default=os.path.expanduser("~/aegis"))
    args = ap.parse_args()
    sys.path.insert(0, os.path.abspath(args.py_dir))

    from atfield.core import Core
    from atfield.model import Event
    from atfield.server import AtFieldServer

    data_dir = tempfile.mkdtemp(prefix="atfield-contract-")
    core = Core({
        "data_dir": data_dir,
        "server": {"auth": {"enabled": False}},
    })

    # 固定夹具：两条事件，eid/ts 写死，两侧看到同一份「已发生过的事」。
    core.store.add_events([
        Event(kind="process.start", source="contract", ts=1735689600.0,
              host="CONTRACT-HOST", user="contract", pid=4242, ppid=1,
              process="sh", cmdline="sh -c true", path="/bin/sh",
              severity="info", eid="contract-1"),
        Event(kind="net.connect", source="contract", ts=1735689601.0,
              host="CONTRACT-HOST", user="contract", pid=4242,
              process="sh", path="127.0.0.1:8866", severity="info",
              subject={"raddr": "127.0.0.1:8866", "rport": 8866,
                       "rip": "127.0.0.1", "public": False},
              eid="contract-2"),
    ])

    srv = AtFieldServer(core, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    deadline = time.time() + 10
    while srv.httpd is None and time.time() < deadline:
        time.sleep(0.01)
    if srv.httpd is None:
        print("fixture: server did not start", file=sys.stderr, flush=True)
        return 3
    print(srv.httpd.server_address[1], flush=True)

    # 等父进程关闭 stdin（或直接杀进程）。不做业务，只保持进程活着。
    try:
        sys.stdin.readline()
    except Exception:
        pass
    try:
        srv.shutdown()
    except Exception:
        pass
    try:
        core.store.close()
    except Exception:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
