#!/usr/bin/env python3
"""Minimal analysis-engine mock for the stage-1 file contract.

This process only reads ``.meta.json`` and ``.stats.jsonl`` after the capture
process has exited. It deliberately does not import the probe crate or any
helper from the e2e harness, so it proves that an independent consumer can get
the captured packet count, drops, mode and filter state from the files alone.
"""

import argparse
import json
import re
import sys

UUID_V4 = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
ISO_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


class Failure(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Failure(message)


def load_json(path, label):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def load_events(path):
    events = []
    with open(path, "r", encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            require(line.endswith("\n"), "stats line {} has no trailing newline".format(number))
            require(line.strip(), "stats line {} is empty".format(number))
            events.append(json.loads(line))
    return events


def main():
    parser = argparse.ArgumentParser(description="read-only nsmBit engine mock")
    parser.add_argument("--meta", required=True)
    parser.add_argument("--stats", required=True)
    parser.add_argument("--expect-interface", required=True)
    parser.add_argument("--expect-mode", choices=("native", "generic"), required=True)
    parser.add_argument("--expect-exit", required=True)
    parser.add_argument("--expect-packets", type=int, required=True)
    parser.add_argument("--expect-filter", default="none")
    args = parser.parse_args()

    meta = load_json(args.meta, "meta")
    require(meta.get("schema_version") == "1", "meta schema_version must be \"1\"")
    require(meta.get("status") == "finished", "meta status must be finished")
    require(meta.get("exit_reason") == args.expect_exit,
            "meta exit_reason is {!r}, expected {!r}".format(
                meta.get("exit_reason"), args.expect_exit))
    require(meta.get("interface") == args.expect_interface,
            "meta interface is {!r}".format(meta.get("interface")))
    require(meta.get("xdp_mode") == args.expect_mode,
            "meta xdp_mode is {!r}".format(meta.get("xdp_mode")))
    require(isinstance(meta.get("promisc"), bool), "meta promisc must be a bool")
    require(isinstance(meta.get("snaplen"), int), "meta snaplen must be an int")
    require(isinstance(meta.get("ring_buffer_bytes"), int),
            "meta ring_buffer_bytes must be an int")
    require(ISO_UTC.match(meta.get("start_time_utc", "")),
            "meta start_time_utc is not ISO-8601 UTC")
    require(ISO_UTC.match(meta.get("end_time_utc", "")),
            "meta end_time_utc is not ISO-8601 UTC")
    require(UUID_V4.match(meta.get("session_id", "")),
            "meta session_id is not a UUID v4")
    session_id = meta["session_id"]

    stats = meta.get("stats")
    require(isinstance(stats, dict), "meta stats must be an object")
    for field in ("packets", "bytes", "drops", "duration_seconds"):
        require(isinstance(stats.get(field), int),
                "meta stats.{} must be an int".format(field))
    require(stats["packets"] == args.expect_packets,
            "meta stats.packets is {}, expected {}".format(
                stats["packets"], args.expect_packets))
    require(stats["drops"] >= 0, "meta stats.drops must be non-negative")

    files = meta.get("files")
    require(isinstance(files, dict), "meta files must be an object")
    require(isinstance(files.get("pcapng"), str), "meta files.pcapng must be a string")
    require(isinstance(files.get("stats_jsonl"), str),
            "meta files.stats_jsonl must be a string")

    filter_value = meta.get("filter")
    if args.expect_filter == "none":
        require(filter_value is None, "meta filter must be null when no filter is set")
    else:
        require(isinstance(filter_value, dict), "meta filter must be an object")
        require(filter_value.get("expression") == args.expect_filter,
                "meta filter expression is {!r}".format(filter_value.get("expression")))

    events = load_events(args.stats)
    require(events, "stats file has no events")
    require(events[0].get("event") == "start", "first stats event must be start")
    require(events[-1].get("event") == "stop", "last stats event must be stop")
    for event in events:
        require(event.get("schema_version") == "1",
                "stats event schema_version must be \"1\"")
        require(event.get("session_id") == session_id,
                "stats event session_id does not match meta")
        require(ISO_UTC.match(event.get("ts", "")),
                "stats event ts is not ISO-8601 UTC")
    stop = events[-1]
    require(stop.get("exit_reason") == args.expect_exit,
            "stats stop exit_reason is {!r}".format(stop.get("exit_reason")))
    require(stop.get("stats", {}).get("packets") == args.expect_packets,
            "stats stop packets does not match meta")

    print(json.dumps({
        "schema_version": meta["schema_version"],
        "session_id": session_id,
        "interface": meta["interface"],
        "xdp_mode": meta["xdp_mode"],
        "promisc": meta["promisc"],
        "snaplen": meta["snaplen"],
        "ring_buffer_bytes": meta["ring_buffer_bytes"],
        "filter": filter_value,
        "packets": stats["packets"],
        "bytes": stats["bytes"],
        "drops": stats["drops"],
        "duration_seconds": stats["duration_seconds"],
        "exit_reason": meta["exit_reason"],
        "events": [event["event"] for event in events],
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Failure as error:
        print("engine-mock: FAIL: {}".format(error), file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError) as error:
        print("engine-mock: FAIL: {}".format(error), file=sys.stderr)
        sys.exit(1)
