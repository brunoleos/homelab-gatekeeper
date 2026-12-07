"""guard: does a shell command change the machine outside the gatekeeper flow? Warns, never blocks.

Quoted strings and heredoc bodies are removed before matching, so `git commit -m "apt install docs"` or a
file written with a heredoc does not trigger a warning.
"""
import json
import re

HEREDOC = re.compile(r"<<-?\s*(['\"]?)(\w+)\1[^\n]*\n.*?\n\s*\2\b", re.S)
QUOTED = re.compile(r"'[^']*'|\"(?:\\.|[^\"\\])*\"")


def strip_literals(command):
    command = HEREDOC.sub("<<heredoc", command)
    return QUOTED.sub('""', command)


def check(pol, command):
    text = strip_literals(command)
    seen, out = set(), []
    for g in pol["guard"]:
        if re.search(g["pattern"], text) and g["message"] not in seen:
            seen.add(g["message"])
            out.append(g["message"])
    return out


def main(pol, command, as_json=False):
    warnings = check(pol, command)
    if as_json:
        print(json.dumps({"warnings": warnings}))
    else:
        for w in warnings:
            print(f"gatekeeper: {w}")
    return 0
