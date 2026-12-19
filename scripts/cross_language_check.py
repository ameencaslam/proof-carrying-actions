#!/usr/bin/env python3
"""Compare full decisions across the Rust, Python and JavaScript implementations.

The check feeds the same policy and JSON-lines requests to each runtime's
``serve`` command. Valid requests must produce identical decision objects. Bad
requests must produce ``pca.error.v1`` objects in every runtime.

Usage:
    cargo build --release --locked
    python3 scripts/cross_language_check.py
"""

import argparse
import json
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_serve(command, policy_path, requests):
    payload = "".join(json.dumps(request, ensure_ascii=False) + "\n" for request in requests)
    process = subprocess.run(
        command + ["serve", "--policy", str(policy_path)],
        input=payload,
        text=True,
        capture_output=True,
        cwd=ROOT,
        timeout=60,
    )
    if process.returncode != 0:
        raise RuntimeError(
            f"{command} failed with {process.returncode}: {process.stderr.strip()}"
        )
    lines = [line for line in process.stdout.splitlines() if line.strip()]
    if len(lines) != len(requests):
        raise RuntimeError(
            f"{command} returned {len(lines)} lines for {len(requests)} requests"
        )
    return [json.loads(line) for line in lines]


def compare(label, policy, requests, commands, temp_dir):
    policy_path = temp_dir / f"policy-{label}.json"
    policy_path.write_text(json.dumps(policy), encoding="utf-8")
    outputs = [run_serve(command, policy_path, requests) for command in commands]
    for index, request in enumerate(requests):
        values = [output[index] for output in outputs]
        is_error = [
            isinstance(value, dict) and value.get("schema") == "pca.error.v1"
            for value in values
        ]
        if all(is_error):
            continue
        if any(is_error):
            raise AssertionError(
                f"{label} request {index}: some runtimes rejected it: {values}"
            )
        if not (values[0] == values[1] == values[2]):
            raise AssertionError(
                f"{label} request {index} differs:\n"
                f"rust={values[0]}\npython={values[1]}\njs={values[2]}"
            )
    return len(requests)


def random_policy(rng, index):
    rule_specs = [
        ("kind", {"eq": rng.choice(["shell.exec", "file.read", "file.write", "desktop.input"])}),
        ("target", {"starts_with": rng.choice(["/workspace/", "/etc/", "/secrets/"])}),
        ("attributes.command", {"contains_any": rng.choice([["rm -rf", "mkfs"], ["git", "echo"], []])}),
        ("attributes.command", {"contains_all": rng.choice([["git", "status"], ["rm", "-rf"], []])}),
        ("attributes.bytes", {rng.choice(["gt", "gte", "lt", "lte"]): rng.choice([0, 10, 1000])}),
        ("attributes.flag", {"eq": rng.choice([True, False])}),
        ("metadata.owner", {"not": {"eq": rng.choice(["agent", "human"])}}),
        ("context.environment", {"in": rng.choice([["development", "staging"], ["production"], []])}),
        ("context.tags", {"contains": rng.choice(["trusted", "prod"])}),
        ("context.tags", {"contains_all": rng.choice([[], ["a"], ["a", "b"]])}),
        ("missing.field", {"exists": rng.choice([True, False])}),
    ]
    rules = []
    for rule_index in range(rng.randint(2, 10)):
        field, condition = rng.choice(rule_specs)
        rules.append(
            {
                "id": f"r-{rule_index}",
                "match": {field: condition},
                "effect": rng.choice(["allow", "ask", "deny"]),
                "reason": f"rule {rule_index}",
            }
        )
    return {
        "schema": "pca.policy.v1",
        "name": f"random-{index}",
        "default": rng.choice(["allow", "ask", "deny"]),
        "rules": rules,
    }


def random_requests(rng, count):
    requests = []
    for index in range(count):
        action = {
            "schema": "pca.action.v1",
            "id": f"act-{index}",
            "kind": rng.choice(["shell.exec", "file.read", "file.write", "desktop.input", "network.request"]),
            "target": rng.choice(["/workspace/a.txt", "/etc/hosts", "/secrets/token", "https://example.com"]),
            "attributes": {
                "command": rng.choice(["git status", "rm -rf /tmp/x", "echo ok", "mkfs /dev/sda"]),
                "bytes": rng.choice([0, 10, 100, 1000]),
                "flag": rng.choice([True, False]),
            },
            "metadata": {"owner": rng.choice(["agent", "human"])},
        }
        context = {
            "environment": rng.choice(["development", "staging", "production"]),
            "tags": rng.choice([["a"], ["a", "b"], ["prod"], []]),
        }
        requests.append({"schema": "pca.request.v1", "action": action, "context": context})
    return requests


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--binary",
        default=str(ROOT / "target" / "release" / "pca"),
        help="path to the Rust pca binary",
    )
    parser.add_argument("--seed", type=int, default=20261219)
    args = parser.parse_args()
    if not Path(args.binary).exists():
        raise SystemExit(f"Rust binary not found: {args.binary}")
    commands = [
        [args.binary],
        [sys.executable, "-m", "pca"],
        ["node", str(ROOT / "implementations" / "javascript" / "bin" / "pca.js")],
    ]
    total = 0
    with tempfile.TemporaryDirectory() as temp:
        temp_dir = Path(temp)
        vectors = json.loads((ROOT / "spec" / "conformance" / "vectors.json").read_text(encoding="utf-8"))
        by_policy = {}
        for case in vectors["vectors"]:
            by_policy.setdefault(case["policy"], []).append(
                {
                    "schema": "pca.request.v1",
                    "action": case["action"],
                    "context": case.get("context", {}),
                }
            )
        for name, requests in sorted(by_policy.items()):
            total += compare(f"vectors-{name}", vectors["policies"][name], requests, commands, temp_dir)

        rng = random.Random(args.seed)
        for index in range(4):
            policy = random_policy(rng, index)
            requests = random_requests(rng, 60)
            total += compare(f"random-{index}", policy, requests, commands, temp_dir)

        examples = ROOT / "examples"
        policy = json.loads((examples / "policies" / "desktop-agent.json").read_text(encoding="utf-8"))
        requests = []
        for kind, target, attributes in [
            ("file.read", "/workspace/a.txt", {}),
            ("file.read", "/secrets/token", {}),
            ("shell.exec", "shell", {"command": "git status"}),
            ("shell.exec", "shell", {"command": "rm -rf /"}),
            ("desktop.input", "screen", {}),
            ("desktop.inspect", "screen", {}),
        ]:
            requests.append(
                {
                    "schema": "pca.request.v1",
                    "action": {
                        "schema": "pca.action.v1",
                        "kind": kind,
                        "target": target,
                        "attributes": attributes,
                    },
                    "context": {"environment": "development"},
                }
            )
        total += compare("desktop-agent", policy, requests, commands, temp_dir)

        base_policy = json.loads((examples / "policy.json").read_text(encoding="utf-8"))
        bad_requests = [
            {"schema": "pca.request.v0", "action": {"schema": "pca.action.v1", "kind": "x"}},
            {"schema": "pca.request.v1", "action": {"schema": "pca.action.v1", "kind": "x", "n": 1.5}},
            {"schema": "pca.request.v1", "action": {"schema": "pca.action.v1", "kind": "x", "extra": 1}},
            {"schema": "pca.request.v1", "action": {"schema": "pca.action.v1", "kind": "  "}},
        ]
        results = compare("invalid-requests", base_policy, bad_requests, commands, temp_dir)
        total += results
        for command in commands:
            outputs = run_serve(command, temp_dir / "policy-invalid-requests.json", bad_requests)
            if any(output.get("schema") != "pca.error.v1" for output in outputs):
                raise AssertionError(f"{command} accepted an invalid request")

    print(f"OK: {total} requests matched across Rust, Python and JavaScript")


if __name__ == "__main__":
    main()
