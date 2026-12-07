#!/usr/bin/env python3
"""Claude Code PreToolUse hook: warn, never block, when a Bash command changes the machine outside the flow.

Reads the hook event from stdin. With warnings it prints a systemMessage for the user and additionalContext for
the model; without, it prints nothing. Any failure exits 0 silently: the hook must never get in the way.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))


def main():
    try:
        from gatekeeper import guard, policy
        from gatekeeper.context import Fail, find_host_dir

        event = json.load(sys.stdin)
        command = (event.get("tool_input") or {}).get("command") or ""
        try:
            pol = policy.load(find_host_dir(cwd=event.get("cwd")))
        except (Fail, ValueError):
            pol = policy.load("/nonexistent")
        warnings = guard.check(pol, command)
    except Exception:
        return 0
    if warnings:
        print(json.dumps({
            "systemMessage": "gatekeeper: " + " | ".join(warnings),
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "additionalContext": "homelab-gatekeeper warning for this command:\n- " + "\n- ".join(warnings)
                + "\nIf this change should persist, declare it in the instance and apply it through the gatekeeper "
                  "(see the homelab-gatekeeper skill). If it was a one-off, say so to the user.",
            },
        }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
