// homelab-gatekeeper for opencode: warn (never block) when a shell command changes the machine outside the
// gatekeeper flow. The rules live in `gatekeeper guard`; this file only translates its answer for opencode:
// a toast for the user before the command runs, and a note appended to the command's output for the model.
// Needs the `gatekeeper` command on PATH; without it the plugin does nothing.
import { execFile } from "node:child_process"
import { promisify } from "node:util"

const run = promisify(execFile)
const pending = new Map()

async function guardWarnings(command, exec = run) {
  try {
    const { stdout } = await exec("gatekeeper", ["guard", "--json", "--", command], { timeout: 5000 })
    return JSON.parse(stdout).warnings || []
  } catch {
    return []
  }
}

export const HomelabGatekeeper = async ({ client }, _options, exec = run) => ({
  "tool.execute.before": async (input, output) => {
    if (input.tool !== "bash" || !output?.args?.command) return
    const warnings = await guardWarnings(output.args.command, exec)
    if (!warnings.length) return
    pending.set(input.callID, warnings)
    try {
      await client.tui.showToast({ body: { title: "gatekeeper", message: warnings.join(" | "), variant: "warning" } })
    } catch {}
  },
  "tool.execute.after": async (input, output) => {
    const warnings = pending.get(input.callID)
    if (!warnings) return
    pending.delete(input.callID)
    output.output = `${output.output ?? ""}\n\n[homelab-gatekeeper] ${warnings.join("\n[homelab-gatekeeper] ")}\n` +
      "If this change should persist, declare it in the instance and apply it through the gatekeeper " +
      "(homelab-gatekeeper skill). If it was a one-off, say so to the user."
  },
})
