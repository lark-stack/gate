#!/usr/bin/env python3
"""Probe Cloudflare edge domains and publish pure CF direct endpoints for edgetunnel."""

from __future__ import annotations

import concurrent.futures
import json
import os
import socket
import ssl
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Curated China-friendly Cloudflare CDN edge domains (no third-party proxy/SSTP hops).
DEFAULT_EDGE_HOSTS: list[tuple[str, int, str]] = [
    ("www.cloudflare-cn.com", 443, "CF-CN"),
    ("saas.sin.fan", 443, "CF-SaaS"),
    ("cf.090227.xyz", 443, "CF-090227"),
    ("cloudflare.182682.xyz", 443, "CF-182682"),
    ("cf.877774.xyz", 443, "CF-877774"),
    ("cf.0sm.com", 443, "CF-0sm"),
    ("cdns.doon.eu.org", 443, "CF-Doon"),
    ("cdn.664667.xyz", 443, "CF-664667"),
    ("freeyx.cloudflare88.eu.org", 443, "CF-FreeYX"),
    ("bestcf.onecf.eu.org", 443, "CF-OneCF"),
    ("www.visa.com.sg", 443, "CF-VisaSG"),
    ("icook.tw", 443, "CF-iCookTW"),
    ("ip.sb", 443, "CF-IPSB"),
    ("www.shopify.com", 443, "CF-Shopify"),
    ("store.ubi.com", 443, "CF-Ubi"),
    # 8443 fallback ports for top edge domains
    ("saas.sin.fan", 8443, "CF-SaaS-8443"),
    ("cf.090227.xyz", 8443, "CF-090227-8443"),
    ("cloudflare.182682.xyz", 8443, "CF-182682-8443"),
    ("cf.877774.xyz", 8443, "CF-877774-8443"),
    ("www.visa.com.sg", 8443, "CF-VisaSG-8443"),
    ("icook.tw", 8443, "CF-iCookTW-8443"),
    ("ip.sb", 8443, "CF-IPSB-8443"),
]


def parse_env_hosts() -> list[tuple[str, int, str]]:
    raw = os.environ.get("EDGE_HOSTS", "").strip()
    if not raw:
        return list(DEFAULT_EDGE_HOSTS)
    result: list[tuple[str, int, str]] = []
    for idx, item in enumerate(raw.split(","), start=1):
        entry = item.strip()
        if not entry:
            continue
        if ":" in entry:
            host, port_s = entry.rsplit(":", 1)
            port = int(port_s)
        else:
            host, port = entry, 443
        label = f"CF-{host.split('.')[0][:12]}" + (f"-{port}" if port != 443 else "")
        result.append((host, port, label or f"CF-{idx:02d}"))
    return result


def probe_edge(host: str, port: int, label: str, timeout: float = 6.0) -> dict[str, Any]:
    start = time.monotonic()
    info: dict[str, Any] = {
        "host": host,
        "port": port,
        "endpoint": f"{host}:{port}",
        "label": label,
        "alive": False,
        "latency_ms": None,
        "colo": None,
        "ip": None,
        "error": None,
    }
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            peer_ip = raw_sock.getpeername()[0]
            info["ip"] = peer_ip
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                tls_sock.settimeout(timeout)
                req = (
                    f"GET /cdn-cgi/trace HTTP/1.1\r\n"
                    f"Host: {host}\r\n"
                    f"User-Agent: cf-edge-probe/1.0\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                tls_sock.sendall(req)
                chunks: list[bytes] = []
                total = 0
                while total < 4096:
                    data = tls_sock.recv(1024)
                    if not data:
                        break
                    chunks.append(data)
                    total += len(data)
        text = b"".join(chunks).decode("utf-8", errors="replace")
        elapsed = int((time.monotonic() - start) * 1000)
        head, _, body = text.partition("\r\n\r\n")
        if " 200 " in head and "fl=" in body and "colo=" in body:
            colo = None
            for line in body.splitlines():
                if line.startswith("colo="):
                    colo = line.split("=", 1)[1].strip()
                    break
            info["alive"] = True
            info["latency_ms"] = elapsed
            info["colo"] = colo
        else:
            first_line = head.splitlines()[0] if head else "empty response"
            info["error"] = f"not CF trace ({first_line})"
    except Exception as exc:
        info["error"] = f"{type(exc).__name__}: {exc}"
    return info


def build_html(payload: dict[str, Any]) -> str:
    rows = []
    for item in payload["alive"]:
        rows.append(
            f"<tr><td><code>{item['endpoint']}</code></td>"
            f"<td>{item['label']}</td>"
            f"<td>{item['colo'] or '-'}</td>"
            f"<td>{item['latency_ms']} ms</td>"
            f"<td><code>{item['ip'] or '-'}</code></td></tr>"
        )
    rows_html = "\n".join(rows) or '<tr><td colspan="5">暂无可用入口</td></tr>'
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Cloudflare 纯净直连优选入口</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; max-width: 900px; margin: 2rem auto; padding: 0 1rem; color: #1f2937; }}
    h1 {{ font-size: 1.4rem; margin-bottom: .4rem; }}
    .meta {{ color: #6b7280; font-size: .9rem; margin-bottom: 1.2rem; }}
    .box {{ background: #f3f4f6; padding: .8rem 1rem; border-radius: 8px; margin-bottom: 1.2rem; }}
    table {{ width: 100%; border-collapse: collapse; font-size: .92rem; }}
    th, td {{ border-bottom: 1px solid #e5e7eb; text-align: left; padding: .55rem .6rem; }}
    th {{ background: #f9fafb; }}
    code {{ background: #f3f4f6; padding: .1rem .35rem; border-radius: 4px; }}
  </style>
</head>
<body>
  <h1>Cloudflare 纯净直连优选入口（零代理跳数）</h1>
  <div class="meta">更新时间：{payload['updated_at']} · 可用 {payload['alive_count']} / {payload['total_checked']} 个</div>
  <div class="box">订阅列表地址：<a href="./nodes.txt">nodes.txt</a>（直接填入 edgetunnel 后台 <code>ADD</code> 配置项）</div>
  <table>
    <thead><tr><th>优选入口</th><th>备注</th><th>CF 节点</th><th>探活耗时</th><th>解析 IP</th></tr></thead>
    <tbody>{rows_html}</tbody>
  </table>
</body>
</html>
"""


def main() -> int:
    candidates = parse_env_hosts()
    timeout = float(os.environ.get("PROBE_TIMEOUT", "6"))
    results: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        futs = [pool.submit(probe_edge, h, p, lbl, timeout) for h, p, lbl in candidates]
        for fut in concurrent.futures.as_completed(futs):
            results.append(fut.result())

    # Preserve original curated priority order, keeping alive endpoints first, then by port (443 before 8443)
    order_map = {f"{h}:{p}": i for i, (h, p, _) in enumerate(candidates)}
    alive = [r for r in results if r["alive"]]
    failed = [r for r in results if not r["alive"]]
    alive.sort(key=lambda r: (0 if r["port"] == 443 else 1, order_map.get(r["endpoint"], 999)))

    if not alive:
        print("ERROR: No alive Cloudflare edge hosts found.")
        return 1

    lines: list[str] = []
    for idx, item in enumerate(alive, start=1):
        lines.append(f"{item['endpoint']}#{item['label']}-{idx:02d}")

    out_dir = Path("public")
    out_dir.mkdir(parents=True, exist_ok=True)
    updated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    payload = {
        "mode": "cf-direct-edge",
        "updated_at": updated_at,
        "total_checked": len(results),
        "alive_count": len(alive),
        "failed_count": len(failed),
        "alive": alive,
        "failed": failed,
    }
    (out_dir / "nodes.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (out_dir / "data.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (out_dir / "index.html").write_text(build_html(payload), encoding="utf-8")

    print(f"Alive: {len(alive)}/{len(results)}")
    for line in lines:
        print(" ", line)
    if failed:
        print("Failed:", ", ".join(f"{f['endpoint']} ({f['error']})" for f in failed))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
