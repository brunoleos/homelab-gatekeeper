import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def claude_hook(command):
    event = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}, "cwd": "/"}
    r = subprocess.run([sys.executable, str(ROOT / "hooks/claude_guard.py")], input=json.dumps(event),
                       capture_output=True, text=True)
    return r.returncode, json.loads(r.stdout) if r.stdout.strip() else None


class ClaudeHook(unittest.TestCase):
    def test_warns_without_blocking(self):
        code, out = claude_hook("sudo apt install nginx")
        self.assertEqual(code, 0)
        self.assertIn("gatekeeper:", out["systemMessage"])
        self.assertEqual(out["hookSpecificOutput"]["hookEventName"], "PreToolUse")
        self.assertNotIn("permissionDecision", out["hookSpecificOutput"])     # never allow or deny for the user

    def test_silent_for_harmless_and_quoted_commands(self):
        for cmd in ("ls -la", "git commit -m 'npm install -g x'"):
            self.assertEqual(claude_hook(cmd), (0, None), cmd)

    def test_broken_input_never_gets_in_the_way(self):
        r = subprocess.run([sys.executable, str(ROOT / "hooks/claude_guard.py")], input="not json",
                           capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout), (0, ""))

    def test_manifests_are_valid_json_with_matching_names(self):
        plugin = json.loads((ROOT / ".claude-plugin/plugin.json").read_text())
        market = json.loads((ROOT / ".claude-plugin/marketplace.json").read_text())
        hooks = json.loads((ROOT / "hooks/hooks.json").read_text())
        self.assertEqual(plugin["name"], market["plugins"][0]["name"])
        self.assertIn("PreToolUse", hooks["hooks"])


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class OpencodePlugin(unittest.TestCase):
    def test_toast_before_and_note_after_only_for_machine_changes(self):
        script = f"""
import {{ HomelabGatekeeper }} from "{ROOT}/adapters/opencode/homelab-gatekeeper.js"
import {{ execFile }} from "node:child_process"
import {{ promisify }} from "node:util"
const real = promisify(execFile)
const exec = (cmd, args, opts) => real("{sys.executable}", ["{ROOT}/bin/gatekeeper", ...args], opts)
const toasts = []
const hooks = await HomelabGatekeeper({{ client: {{ tui: {{ showToast: async (o) => toasts.push(o.body) }} }} }}, undefined, exec)
const result = {{}}
for (const [id, command] of [["a", "pip install requests"], ["b", "ls"]]) {{
  const out = {{ output: "ran" }}
  await hooks["tool.execute.before"]({{ tool: "bash", callID: id }}, {{ args: {{ command }} }})
  await hooks["tool.execute.after"]({{ tool: "bash", callID: id }}, out)
  result[id] = out.output
}}
console.log(JSON.stringify({{ result, toasts }}))
"""
        with tempfile.NamedTemporaryFile("w", suffix=".mjs", delete=False) as f:
            f.write(script)
        self.addCleanup(Path(f.name).unlink)
        r = subprocess.run(["node", f.name], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        self.assertIn("[homelab-gatekeeper]", data["result"]["a"])
        self.assertEqual(data["result"]["b"], "ran")
        self.assertEqual([t["variant"] for t in data["toasts"]], ["warning"])


if __name__ == "__main__":
    unittest.main()
