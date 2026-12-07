/**
 * peekaboo for Pi: block prompts and tool calls that contain secrets, redact stored
 * secrets from every tool result, and tell the agent which secret names exist.
 * All checks run in the `peekaboo` binary; this file only forwards events.
 * Fails open: if peekaboo is missing or errors, nothing is blocked.
 * Installed by `peekaboo install pi` (PEEKABOO_BIN is filled in then).
 */
import { execFileSync } from "node:child_process";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

const BIN = "PEEKABOO_BIN";

function ask(payload: Record<string, unknown>): any {
	try {
		const out = execFileSync(BIN, ["hook", "pi"], {
			input: JSON.stringify(payload),
			encoding: "utf8",
			timeout: 5000,
		});
		return out.trim() ? JSON.parse(out) : null;
	} catch {
		return null;
	}
}

export default function (pi: ExtensionAPI) {
	pi.on("session_start", async (_event, ctx) => {
		const r = ask({ event: "context" });
		if (r?.warning) ctx.ui.notify(r.warning, "warning");
	});

	pi.on("before_agent_start", async (event) => {
		const r = ask({ event: "context" });
		const sections = (event as any).systemPromptOptions?.sections;
		if (r?.context && sections) sections["peekaboo"] = r.context;
	});

	pi.on("input", async (event, ctx) => {
		if (event.source === "extension") return { action: "continue" };
		const r = ask({ event: "prompt", text: event.text });
		if (r?.block) {
			ctx.ui.notify(r.reason, "warning");
			return { action: "handled" };
		}
		return { action: "continue" };
	});

	pi.on("tool_call", async (event) => {
		const r = ask({ event: "tool_call", tool: event.toolName, input: event.input });
		if (r?.block) return { block: true, reason: r.reason };
		return undefined;
	});

	pi.on("tool_result", async (event) => {
		const r = ask({ event: "tool_result", content: event.content });
		if (r?.content) return { content: r.content };
		return undefined;
	});
}
