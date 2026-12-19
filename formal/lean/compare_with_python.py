#!/usr/bin/env python3
"""Generate cases, compare the Lean model with the Python reference engine.

The script creates deterministic random policies, actions and contexts,
computes the expected decision with pca.engine.decide, writes Lean `#guard`
checks for effect, rule, reason and matched_rules, and compiles the result
with the Lean model and proofs.

Usage:
    python3 formal/lean/compare_with_python.py --cases 80
    LEAN_BIN=/path/to/lean python3 formal/lean/compare_with_python.py
"""

import argparse
import json
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pca.engine import decide  # noqa: E402

EFFECTS = ["allow", "ask", "deny"]
KINDS = ["shell.exec", "file.read", "file.write", "network.request", "custom.tool"]
TARGETS = [
    "/workspace/a.txt",
    "/workspace/.env",
    "/etc/hosts",
    "/secrets/token",
    "https://example.com/api",
    "shell",
]
COMMANDS = [
    "git status",
    "rm -rf /tmp/cache",
    "echo ok",
    "dd if=/dev/zero of=/tmp/x",
    "python3 app.py",
]
ENVIRONMENTS = ["development", "production", "staging"]


def lean_str(value):
    return json.dumps(value, ensure_ascii=False)


def lean_value(value):
    if value is None:
        return "Value.null"
    if isinstance(value, bool):
        return "Value.bool true" if value else "Value.bool false"
    if isinstance(value, int):
        return f"Value.int ({value})"
    if isinstance(value, str):
        return f"Value.str {lean_str(value)}"
    if isinstance(value, list):
        return "Value.arr [" + ", ".join(lean_value(item) for item in value) + "]"
    if isinstance(value, dict):
        items = ", ".join(
            f"({lean_str(key)}, {lean_value(value[key])})" for key in sorted(value)
        )
        return f"Value.obj [{items}]"
    raise TypeError(f"unsupported value: {type(value)!r}")


def lean_condition(condition):
    if isinstance(condition, dict):
        ops = []
        for key in condition:
            value = condition[key]
            if key == "eq":
                ops.append(f"Op.eq ({lean_value(value)})")
            elif key == "ne":
                ops.append(f"Op.ne ({lean_value(value)})")
            elif key == "in":
                ops.append(
                    "Op.in [" + ", ".join(lean_value(item) for item in value) + "]"
                )
            elif key == "not_in":
                ops.append(
                    "Op.not_in [" + ", ".join(lean_value(item) for item in value) + "]"
                )
            elif key == "contains":
                ops.append(f"Op.contains ({lean_value(value)})")
            elif key == "not_contains":
                ops.append(f"Op.not_contains ({lean_value(value)})")
            elif key == "contains_any":
                ops.append(
                    "Op.contains_any ["
                    + ", ".join(lean_value(item) for item in value)
                    + "]"
                )
            elif key == "contains_all":
                ops.append(
                    "Op.contains_all ["
                    + ", ".join(lean_value(item) for item in value)
                    + "]"
                )
            elif key == "starts_with":
                ops.append(f"Op.starts_with {lean_str(value)}")
            elif key == "ends_with":
                ops.append(f"Op.ends_with {lean_str(value)}")
            elif key == "exists":
                ops.append("Op.exists true" if value else "Op.exists false")
            elif key in ("gt", "gte", "lt", "lte"):
                ops.append(f"Op.{key} ({value})")
            elif key == "not":
                ops.append(f"Op.not ({lean_condition(value)})")
            else:
                raise ValueError(f"unsupported condition operator: {key}")
        return "Condition.ops [" + ", ".join(ops) + "]"
    return f"Condition.lit ({lean_value(condition)})"


def lean_policy(policy):
    rules = []
    for rule in policy["rules"]:
        conditions = ", ".join(
            f"([{', '.join(lean_str(part) for part in path.split('.'))}], {lean_condition(cond)})"
            for path, cond in rule["match"].items()
        )
        rules.append(
            "{ id := %s, conditions := [%s], effect := Effect.%s, reason := %s }"
            % (lean_str(rule["id"]), conditions, rule["effect"], lean_str(rule["reason"]))
        )
    return (
        "{ default := Effect.%s, rules := [%s] }"
        % (policy["default"], ", ".join(rules))
    )


def lean_fields(fields):
    return (
        "(["
        + ", ".join(f"({lean_str(key)}, {lean_value(fields[key])})" for key in sorted(fields))
        + "] : List (String × Value))"
    )


def pick_condition(rng):
    paths = [
        "kind",
        "target",
        "attributes.command",
        "attributes.bytes",
        "attributes.flag",
        "metadata.owner",
        "context.environment",
        "context.trusted",
        "context.attempts",
        "context.tags",
        "missing.field",
    ]
    path = rng.choice(paths)
    if path == "kind":
        op = rng.choice(["eq", "ne", "in", "not_in"])
        if op in ("eq", "ne"):
            return path, {op: rng.choice(KINDS)}
        return path, {op: rng.sample(KINDS, rng.randint(1, 3))}
    if path == "target":
        op = rng.choice(
            ["eq", "starts_with", "ends_with", "contains", "contains_any", "not_contains", "exists"]
        )
        if op in ("eq", "contains", "not_contains"):
            return path, {op: rng.choice(TARGETS)}
        if op == "starts_with":
            return path, {op: rng.choice(["/workspace/", "/etc/", "https://"])}
        if op == "ends_with":
            return path, {op: rng.choice([".txt", ".env", "/api", "hosts"])}
        if op == "contains_any":
            return path, {op: rng.choice([["/workspace/", "/tmp/"], ["e", "s"], []])}
        return path, {"exists": rng.choice([True, False])}
    if path == "attributes.command":
        op = rng.choice(["contains", "contains_any", "contains_all", "starts_with", "eq"])
        if op == "contains":
            return path, {op: rng.choice(["rm -rf", "git", "dd if=", "python"])}
        if op == "contains_any":
            return path, {op: rng.choice([["rm -rf", "mkfs"], ["git", "echo"], []])}
        if op == "contains_all":
            return path, {op: rng.choice([["git", "status"], ["rm", "-rf"], []])}
        if op == "starts_with":
            return path, {op: rng.choice(["git", "rm", "echo"])}
        return path, {op: rng.choice(COMMANDS)}
    if path == "attributes.bytes":
        op = rng.choice(["gt", "gte", "lt", "lte", "eq", "exists"])
        if op == "exists":
            return path, {"exists": rng.choice([True, False])}
        return path, {op: rng.choice([0, 1, 100, 1000])}
    if path == "attributes.flag":
        return path, {rng.choice(["eq", "ne", "exists"]): rng.choice([True, False])}
    if path == "metadata.owner":
        op = rng.choice(["eq", "ne", "exists", "not"])
        if op == "exists":
            return path, {"exists": rng.choice([True, False])}
        if op == "not":
            return path, {"not": {"eq": rng.choice(["a", "b", "c"])}}
        return path, {op: rng.choice(["a", "b", "c"])}
    if path == "context.environment":
        op = rng.choice(["eq", "in", "not_in"])
        if op == "eq":
            return path, {op: rng.choice(ENVIRONMENTS)}
        return path, {op: rng.sample(ENVIRONMENTS, rng.randint(1, 3))}
    if path == "context.trusted":
        return path, {"eq": rng.choice([True, False])}
    if path == "context.attempts":
        return path, {rng.choice(["gt", "gte", "lt", "lte"]): rng.choice([0, 1, 2, 5])}
    if path == "context.tags":
        return path, {
            rng.choice(["contains", "contains_any", "contains_all", "not_contains"]):
                rng.choice([["one"], ["one", "two"], []])
        }
    return path, {"exists": rng.choice([True, False])}


def pick_condition_tree(rng, depth=0):
    path, condition = pick_condition(rng)
    op, value = next(iter(condition.items()))
    if depth < 1 and rng.random() < 0.2:
        inner = {op: value}
        if rng.random() < 0.5:
            condition = {"not": inner}
        else:
            condition = {"not": {"not": inner}}
    return path, condition


def make_policy(rng):
    rule_count = rng.randint(1, 5)
    rules = []
    for index in range(rule_count):
        match = {}
        for _ in range(rng.randint(0, 2)):
            path, condition = pick_condition_tree(rng)
            match[path] = condition
        rules.append(
            {
                "id": f"r{index}",
                "match": match,
                "effect": rng.choice(EFFECTS),
                "reason": f"reason {index}",
            }
        )
    return {"schema": "pca.policy.v1", "default": rng.choice(EFFECTS), "rules": rules}


def make_action(rng):
    action = {
        "schema": "pca.action.v1",
        "kind": rng.choice(KINDS),
    }
    if rng.random() < 0.85:
        action["target"] = rng.choice(TARGETS)
    if rng.random() < 0.8:
        action["attributes"] = {
            "command": rng.choice(COMMANDS),
            "bytes": rng.choice([0, 1, 50, 128, 5000]),
            "flag": rng.choice([True, False]),
        }
    if rng.random() < 0.5:
        action["metadata"] = {"owner": rng.choice(["a", "b", "c"])}
    return action


def make_context(rng):
    context = {
        "environment": rng.choice(ENVIRONMENTS),
        "trusted": rng.choice([True, False]),
        "attempts": rng.choice([0, 1, 2, 4]),
    }
    if rng.random() < 0.5:
        context["tags"] = rng.sample(["one", "two", "three"], rng.randint(0, 3))
    return context


def build_checks(cases):
    lines = []
    for index, (policy, action, context, decision) in enumerate(cases):
        lines.append(f"private def policy{index} : Policy := {lean_policy(policy)}")
        lines.append(f"private def action{index} : List (String × Value) := {lean_fields(action)}")
        lines.append(f"private def context{index} : List (String × Value) := {lean_fields(context)}")
        lines.append(
            f"#guard decide ((decide policy{index} action{index} context{index}).effect "
            f"= Effect.{decision['effect']})"
        )
        rule = decision["rule"]
        expected_rule = "none" if rule is None else f"some {lean_str(rule)}"
        lines.append(
            f"#guard ((decide policy{index} action{index} context{index}).rule == {expected_rule})"
        )
        lines.append(
            f"#guard ((decide policy{index} action{index} context{index}).matchedRules == "
            + "["
            + ", ".join(lean_str(item) for item in decision["matched_rules"])
            + "])"
        )
        lines.append(
            f"#guard ((decide policy{index} action{index} context{index}).reason == "
            + lean_str(decision["reason"])
            + ")"
        )
        lines.append("")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", type=int, default=80)
    parser.add_argument("--seed", type=int, default=20261219)
    parser.add_argument("--lean", default=os.environ.get("LEAN_BIN", "lean"))
    args = parser.parse_args()

    rng = random.Random(args.seed)
    cases = []
    for _ in range(args.cases):
        policy = make_policy(rng)
        action = make_action(rng)
        context = make_context(rng)
        decision = decide(policy, action, context)
        cases.append((policy, action, context, decision))

    model = (HERE / "Model.lean").read_text(encoding="utf-8")
    checks = build_checks(cases)
    source = model + "\nopen Pca\n\n" + checks

    with tempfile.TemporaryDirectory() as tmp:
        lean_file = Path(tmp) / "Compare.lean"
        lean_file.write_text(source, encoding="utf-8")
        result = subprocess.run(
            [args.lean, str(lean_file)],
            cwd=tmp,
            capture_output=True,
            text=True,
            check=False,
        )
    if result.returncode != 0:
        sys.stderr.write(result.stdout)
        sys.stderr.write(result.stderr)
        print(f"FAILED: Lean rejected the generated checks ({args.cases} cases).")
        return 1
    print(
        f"OK: {args.cases} generated cases matched the Python reference "
        f"(effect, rule, matched_rules and reason)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
