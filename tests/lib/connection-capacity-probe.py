#!/usr/bin/env python3
"""Open and HOLD CONNECT tunnels through Internet Access, then count what the Server admitted.

Internet Access has two separate limits: open connections of one source address, and open connections of the whole
Server. A burst of short connections shows neither, so every tunnel stays open until all attempts have ended.
--sources gives local addresses to bind, so that one machine is several sources (127.0.0.2, ... on the Server itself).
"""
import argparse, concurrent.futures, json, select, socket, sys, time


def attempt(args, source):
    try:
        channel = socket.create_connection((args.proxy, args.port), args.timeout, (source, 0) if source else None)
    except OSError as exc:
        return type(exc).__name__, None
    try:
        channel.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (args.target, args.target)).encode())
        words = channel.recv(256).split(b"\r\n", 1)[0].split()
        status = words[1].decode() if len(words) > 1 and words[0].startswith(b"HTTP/1.") else "closed"
    except OSError as exc:
        status = type(exc).__name__
    if status == "200":
        return status, channel
    channel.close()
    return status, None


def still_open(tunnels):
    """A readable tunnel was closed by the other side: it no longer counts."""
    ended = set(select.select(tunnels, [], [], 0)[0]) if tunnels else set()
    for channel in ended:
        channel.close()
    return [channel for channel in tunnels if channel not in ended]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("proxy")
    parser.add_argument("port", type=int)
    parser.add_argument("--target", default="example.com:443")
    parser.add_argument("--sources", default="")
    parser.add_argument("--each", type=int, required=True, help="attempts of every source")
    parser.add_argument("--at-once", type=int, default=4, help="attempts of one source that run together")
    parser.add_argument("--extra-source", help="one more attempt from this address while all tunnels are open")
    parser.add_argument("--hold", type=float, default=0, help="seconds to keep the load of one source")
    parser.add_argument("--timeout", type=float, default=20)
    parser.add_argument("--expect-open", type=int, required=True)
    parser.add_argument("--expect-extra", default="200")
    parser.add_argument("--failure-load", action="store_true", help="no attempt may open; each must get an HTTP answer")
    args = parser.parse_args()
    sources = [item for item in args.sources.split(",") if item] or [None]
    jobs = [source for _ in range(args.each) for source in sources]
    started, tunnels, statuses, per_source = time.monotonic(), [], {}, {}
    with concurrent.futures.ThreadPoolExecutor(args.at_once * len(sources)) as pool:
        for source, (status, channel) in zip(jobs, pool.map(lambda item: attempt(args, item), jobs)):
            statuses[status] = statuses.get(status, 0) + 1
            if channel:
                tunnels.append(channel)
                per_source[source or "default"] = per_source.get(source or "default", 0) + 1
    result = {"attempts": len(jobs), "statuses": statuses, "open_per_source": per_source,
              "open_seconds": round(time.monotonic() - started, 2)}
    if args.extra_source:
        result["extra"], channel = attempt(args, args.extra_source)
        if channel:
            channel.close()
    result["open"] = len(still_open(tunnels))
    print("HELD " + json.dumps(result, sort_keys=True), flush=True)
    # The destination closes a silent tunnel after some seconds. Open it again, so that the load stays.
    ends, result["least_open_in_hold"] = time.monotonic() + args.hold, result["open"]
    while time.monotonic() < ends:
        time.sleep(1)
        tunnels = still_open(tunnels)
        result["least_open_in_hold"] = min(result["least_open_in_hold"], len(tunnels))
        for _ in range(args.expect_open - len(tunnels)):
            channel = attempt(args, sources[0])[1]
            if channel:
                tunnels.append(channel)
    for channel in tunnels:
        channel.close()
    time.sleep(2)
    result["after_release"], channel = attempt(args, sources[0])
    if channel:
        channel.close()
    if args.failure_load:
        ok = not tunnels and all(status.startswith("50") for status in statuses)
    else:
        ok = (result["open"] == args.expect_open and result["after_release"] == "200"
              and statuses.get("503", 0) == len(jobs) - args.expect_open
              and result.get("extra", args.expect_extra) == args.expect_extra)
    print(("OK " if ok else "NOT_OK ") + json.dumps(result, sort_keys=True), flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
