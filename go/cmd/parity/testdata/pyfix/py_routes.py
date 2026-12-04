#!/usr/bin/env python3
"""从 atfield/server.py 静态抽取 Python 侧的 API 路由清单（AST，不 import 服务）。

为什么要静态抽取而不是「起服务挨个试」：路由是代码事实，试不出来的是
「代码里根本没写的路径」。要让「Python 有 77 条、Go 有 28 条、交集多少」
这个数字可复核，必须先把两侧的**声明面**摆出来，再谈响应字段。

计数规则（写死在这里，避免每次手数出不同结果）：
  1. do_GET / do_POST 里 `if path == "/api/..."` 的分支，一条算一条；
  2. POST_CAP 字典的键（写操作能力表）同样算 POST 路由；
  3. 通用守卫 `path.startswith("/api/")` 不算路由——它是鉴权兜底；
  4. 前缀分发 `path.startswith("/api/firewall/")` 不单独计数：它的 5 个
     具体动作（block/unblock/flush/attach/detach）都在 POST_CAP 里，
     已经各算一条，再算一条前缀会把数字虚增。

输出 JSON：{"routes":[{"method","path"}...], "counts": {...}, "meta": {...}}
"""
from __future__ import annotations

import argparse
import ast
import json
import os


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--py-dir", default=os.path.expanduser("~/aegis"))
    args = ap.parse_args()

    path = os.path.join(os.path.abspath(args.py_dir), "atfield", "server.py")
    with open(path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), filename=path)

    routes = set()
    branch_routes = set()
    post_cap = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name in ("do_GET", "do_POST"):
            method = "GET" if node.name == "do_GET" else "POST"
            for sub in ast.walk(node):
                if (isinstance(sub, ast.Compare)
                        and isinstance(sub.left, ast.Name)
                        and sub.left.id == "path"):
                    for op, cmp in zip(sub.ops, sub.comparators):
                        if (isinstance(op, ast.Eq) and isinstance(cmp, ast.Constant)
                                and isinstance(cmp.value, str)
                                and cmp.value.startswith("/api/")):
                            routes.add((method, cmp.value))
                            branch_routes.add((method, cmp.value))

    for node in ast.walk(tree):
        target = None
        value = None
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id == "POST_CAP":
                    target, value = t, node.value
        elif isinstance(node, ast.AnnAssign):
            # `POST_CAP: Dict[str, str] = {...}` 是 AnnAssign。只认 Assign
            # 会把 /api/firewall/ 的 5 个动作（block/unblock/flush/attach/detach）
            # 全漏掉——它们没有独立的 path== 分支，只存在于这张能力表里。
            if isinstance(node.target, ast.Name) and node.target.id == "POST_CAP":
                target, value = node.target, node.value
        if target is not None and isinstance(value, ast.Dict):
            for k in value.keys:
                if isinstance(k, ast.Constant) and isinstance(k.value, str):
                    post_cap.add(k.value)
                    routes.add(("POST", k.value))

    declared_only = sorted(post_cap - {p for m, p in branch_routes if m == "POST"})
    out = {
        "routes": [{"method": m, "path": p} for m, p in sorted(routes, key=lambda x: (x[1], x[0]))],
        "counts": {
            "total": len(routes),
            "get": sum(1 for m, _ in routes if m == "GET"),
            "post": sum(1 for m, _ in routes if m == "POST"),
        },
        "branch_only_total": len(branch_routes),
        "meta": {
            "source": path,
            "rule": "path== 分支 + POST_CAP（前缀分发展开为具体动作）；通用 /api/ 守卫不计数",
            "post_cap_declared_only": declared_only,
        },
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
