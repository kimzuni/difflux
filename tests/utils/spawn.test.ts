import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	evaluateSubprocessResult,
	runSubprocess,
	withCommandLogging,
} from "@/utils/index.ts";



describe("subprocess runner", () => {
	it("captures stdout, stderr, and exitCode cleanly", async () => {
		const res = await runSubprocess(["echo", "difflux-ok"], 5000);
		expect(res.exitCode).toBe(0);
		expect(res.timedOut).toBe(false);
		expect(res.stdout.trim()).toBe("difflux-ok");
	});

	it("kills long-running subprocesses when timeoutMs expires", async () => {
		const res = await runSubprocess(["sleep", "5"], 40);
		expect(res.timedOut).toBe(true);
	});

	it("runs without a timeout when timeoutMs is omitted", async () => {
		const res = await runSubprocess(["echo", "no-timeout"]);
		expect(res.exitCode).toBe(0);
		expect(res.timedOut).toBe(false);
		expect(res.stdout.trim()).toBe("no-timeout");
	});
});

describe("evaluateSubprocessResult", () => {
	it("returns usable output with no warnings on clean exit", () => {
		const res = evaluateSubprocessResult(
			"nmap",
			"app.local",
			{ exitCode: 0, stdout: "<nmaprun/>", stderr: "", timedOut: false },
			5000,
		);
		expect(res.hasUsableOutput).toBe(true);
		expect(res.warnings).toEqual([]);
	});

	it("records timeout warning while preserving usable partial stdout", () => {
		const res = evaluateSubprocessResult(
			"katana",
			"http://app.local",
			{ exitCode: 143, stdout: "{\"request\":{}}", stderr: "", timedOut: true },
			1000,
		);
		expect(res.hasUsableOutput).toBe(true);
		expect(res.warnings).toEqual(["katana timed out after 1000ms for http://app.local"]);
	});

	it("marks output unusable on non-zero exit with empty stdout and falls back when stderr is blank", () => {
		const withStderr = evaluateSubprocessResult(
			"nuclei",
			"http://app.local",
			{ exitCode: 2, stdout: "   ", stderr: "invalid flag", timedOut: false },
			5000,
		);
		expect(withStderr.hasUsableOutput).toBe(false);
		expect(withStderr.warnings[0]).toContain("exited with code 2: invalid flag");

		const noStderr = evaluateSubprocessResult(
			"nmap",
			"app.local",
			{ exitCode: 1, stdout: "", stderr: "  ", timedOut: false },
			5000,
		);
		expect(noStderr.hasUsableOutput).toBe(false);
		expect(noStderr.warnings[0]).toContain("no output");
	});
});

describe("withCommandLogging", () => {
	it("logs the exact quoted command on start and delegates to the wrapped runner", async () => {
		const lines: [string, string, number | undefined][] = [];
		const log = (stage: string, message: string, durationMs?: number) => lines.push([stage, message, durationMs]);
		const runner = withCommandLogging(() => Promise.resolve({ exitCode: 3, stdout: "out", stderr: "", timedOut: false }), log, "Recon");
		const res = await runner(["nmap", "-sV", "-H", "X-Test: a b", "127.0.0.1"], 1_000);
		expect(res.exitCode).toBe(3);
		expect(lines).toEqual([["Recon", "Running nmap: nmap -sV -H 'X-Test: a b' 127.0.0.1", undefined]]);
		expect(withCommandLogging(() => Promise.resolve(res), log, "Scan")([], 1_000)).resolves.toBe(res);
		expect(lines[1]).toEqual(["Scan", "Running command: ", undefined]);
	});
});
