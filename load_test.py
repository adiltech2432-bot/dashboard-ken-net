#!/usr/bin/env python3
"""Bounded concurrent HTTP probe for the dashboard health endpoint.

This intentionally avoids login or state-changing routes. Use against a staging
deployment first; it reports controlled 503 backpressure separately from errors.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import statistics
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def request_once(url: str, timeout: float) -> tuple[int | str, float]:
    start = time.perf_counter()
    try:
        with urlopen(Request(url, headers={"Connection": "close", "User-Agent": "KEN-NET-load-test/1.0"}),
                     timeout=timeout) as response:
            response.read(4096)
            status: int | str = response.status
    except HTTPError as exc:
        status = exc.code
        exc.close()
    except (TimeoutError, URLError, OSError) as exc:
        status = type(exc).__name__
    return status, (time.perf_counter() - start) * 1000


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="Health endpoint, e.g. https://host/dashboard/healthz")
    parser.add_argument("--users", type=int, default=500, help="simultaneous synthetic clients (default: 500)")
    parser.add_argument("--timeout", type=float, default=10, help="per-request timeout in seconds")
    args = parser.parse_args()
    if not args.url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
        parser.error("Use HTTPS for remote hosts; plain HTTP is allowed only on loopback.")
    if not 1 <= args.users <= 2000:
        parser.error("--users must be between 1 and 2000")
    results = []
    with ThreadPoolExecutor(max_workers=args.users, thread_name_prefix="synthetic-client") as pool:
        futures = [pool.submit(request_once, args.url, args.timeout) for _ in range(args.users)]
        for future in as_completed(futures):
            results.append(future.result())
    statuses: dict[str, int] = {}
    for status, _ in results:
        key = str(status)
        statuses[key] = statuses.get(key, 0) + 1
    durations = sorted(ms for _, ms in results)
    percentile = lambda p: round(durations[min(len(durations) - 1, int((len(durations) - 1) * p))], 1)
    print(json.dumps({"requests": len(results), "statuses": statuses,
                      "latency_ms": {"median": round(statistics.median(durations), 1),
                                     "p95": percentile(.95), "p99": percentile(.99),
                                     "max": round(max(durations), 1)}}, indent=2))
    return 1 if any(not (isinstance(status, int) and status in (200, 503)) for status, _ in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
