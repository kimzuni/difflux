import {
	rm,
} from "node:fs/promises";
import {
	tmpdir,
} from "node:os";
import {
	join,
} from "node:path";

import {
	afterAll,
	describe,
	expect,
	it,
} from "bun:test";

import {
	validateNucleiTemplate,
	writeAndValidateNucleiTemplate,
} from "@/compiler/index.ts";
import {
	type VulnerabilityFinding,
} from "@/types/index.ts";



const TEMP_DIR = join(tmpdir(), `difflux-validator-test-${Date.now()}`);

const CONFIRMED_FINDING: VulnerabilityFinding = {
	id: "heuristic:canary:1",
	title: "Unencoded Parameter Reflection (q)",
	severity: "medium",
	status: "Confirmed",
	category: "xss",
	endpointUrl: "http://app.local:8080/search",
	parameter: "q",
	description: "Diagnostic reflection token appeared exclusively in probe response.",
	source: "heuristic",
	detectedAt: "2026-12-11T00:00:00.000Z",
	evidence: {
		baseline: { status: 200, bodyLength: 42, latencyMs: 5, structureHash: "h1", headers: {} },
		probeRequest: { method: "GET", url: "http://app.local:8080/search?q=difflux_canary_1", headers: {} },
		probeResponse: { status: 200, bodyLength: 58, latencyMs: 6, structureHash: "h1", headers: {} },
		diff: {
			statusDelta: 0,
			lengthDelta: 16,
			latencyDeltaMs: 1,
			structureHashChanged: false,
			reflectionMatched: true,
			matchedIndicators: [],
		},
		curlCommand: "curl -sS -i 'http://app.local:8080/search?q=difflux_canary_1'",
	},
};



afterAll(async () => {
	await rm(TEMP_DIR, { recursive: true, force: true });
});



describe("Nuclei template validator", () => {
	it("writes template to disk and invokes nuclei -validate -duc -t <path>", async () => {
		let capturedCmd: string[] = [];
		const written = await writeAndValidateNucleiTemplate(CONFIRMED_FINDING, TEMP_DIR, {
			runCmd: (cmd) => {
				capturedCmd = cmd;
				return Promise.resolve({ exitCode: 0, stdout: "ok", stderr: "", timedOut: false });
			},
		});

		expect(capturedCmd).toEqual(["nuclei", "-validate", "-duc", "-t", written.filePath]);
		expect(written.validation.valid).toBe(true);
		expect(await Bun.file(written.filePath).exists()).toBe(true);
	});

	it("validates generated template with real nuclei binary when installed", async () => {
		if (!Bun.which("nuclei")) return;

		const written = await writeAndValidateNucleiTemplate(CONFIRMED_FINDING, TEMP_DIR, {
			runCmd: async (cmd) => {
				const proc = Bun.spawn(cmd, {
					stdout: "pipe",
					stderr: "pipe",
					env: { ...process.env, HOME: TEMP_DIR, XDG_CONFIG_HOME: TEMP_DIR },
				});
				const [stdout, stderr, exitCode] = await Promise.all([
					new Response(proc.stdout).text(),
					new Response(proc.stderr).text(),
					proc.exited,
				]);
				return { exitCode, stdout, stderr, timedOut: false };
			},
		});

		expect(written.validation.valid).toBe(true);
	});

	it("reports timeout, non-zero exit, and spawn failures cleanly in validateNucleiTemplate", async () => {
		const timedOut = await validateNucleiTemplate("/tmp/a.yaml", {
			runCmd: () => Promise.resolve({ exitCode: 1, stdout: "", stderr: "timeout", timedOut: true }),
		});
		expect(timedOut.valid).toBe(false);
		expect(timedOut.warnings.some((w) => w.includes("timed out"))).toBe(true);

		const failed = await validateNucleiTemplate("/tmp/a.yaml", {
			runCmd: () => Promise.reject(new Error("spawn ENOENT")),
		});
		expect(failed.valid).toBe(false);
		expect(failed.warnings[0]).toContain("spawn ENOENT");
	});
});
