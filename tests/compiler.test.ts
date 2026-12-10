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
	parse,
} from "yaml";

import {
	compileFindingToNucleiYaml,
	writeAndValidateNucleiTemplate,
} from "@/compiler/index.ts";
import {
	type ExploitStep,
	type VulnerabilityFinding,
} from "@/types/index.ts";



const TEMP_DIR = join(tmpdir(), `difflux-compiler-test-${Date.now()}`);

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
		baseline: {
			status: 200,
			bodyLength: 42,
			latencyMs: 5,
			structureHash: "h1",
			headers: { "content-type": "text/html" },
		},
		probeRequest: {
			method: "GET",
			url: "http://app.local:8080/search?q=difflux_canary_1",
			headers: { "X-Probe": "1" },
		},
		probeResponse: {
			status: 200,
			bodyLength: 58,
			latencyMs: 6,
			structureHash: "h1",
			headers: { "content-type": "text/html" },
		},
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



describe("Nuclei YAML compiler", () => {
	it("compiles a single-step Confirmed finding into valid Nuclei v3 YAML with collision-resistant ID", () => {
		const compiled = compileFindingToNucleiYaml(CONFIRMED_FINDING);
		expect(compiled.templateId).toMatch(/^difflux-xss-unencoded-parameter-reflection-q-[a-f0-9]{1,6}$/);
		expect(compiled.fileName).toBe(`${compiled.templateId}.yaml`);

		const otherEndpoint = compileFindingToNucleiYaml({
			...CONFIRMED_FINDING,
			endpointUrl: "http://app.local:8080/v2/search",
		});
		expect(otherEndpoint.templateId).not.toBe(compiled.templateId);

		const doc = parse(compiled.yamlContent) as {
			id: string;
			info: { name: string; author: string; severity: string; tags: string };
			http: { method: string; path: string[]; matchers: { type: string; words?: string[]; status?: number[] }[] }[];
		};

		expect(doc.id).toBe(compiled.templateId);
		expect(doc.info.author).toBe("difflux");
		expect(doc.info.severity).toBe("medium");
		expect(doc.info.tags).toBe("difflux,xss");
		expect(doc.http[0]?.method).toBe("GET");
		expect(doc.http[0]?.path).toEqual(["{{BaseURL}}/search?q=difflux_canary_1"]);
		expect(doc.http[0]?.matchers).toHaveLength(2);
		expect(doc.http[0]?.matchers[1]?.words).toEqual(["difflux_canary_1"]);
	});

	it("compiles multi-step chains into raw HTTP requests with extractors and cookie-reuse", () => {
		const steps: ExploitStep[] = [
			{
				name: "fetch-token",
				method: "POST",
				url: "http://app.local:8080/auth/token",
				body: "{\"user\":\"guest\"}",
				extract: [
					{ name: "authToken", from: "body", pattern: "\"token\":\"([^\"]+)\"" },
					{ name: "sid", from: "cookie", pattern: "sid" },
				],
			},
			{
				name: "access-admin",
				method: "GET",
				url: "http://app.local:8080/api/admin",
				headers: { Authorization: "Bearer {{authToken}}" },
			},
		];

		const chainFinding: VulnerabilityFinding = {
			...CONFIRMED_FINDING,
			id: "ai-chain:1",
			title: "Token-to-Admin Chain",
			category: "auth",
			severity: "high",
			evidence: {
				...CONFIRMED_FINDING.evidence!,
				diff: {
					...CONFIRMED_FINDING.evidence!.diff,
					reflectionMatched: false,
					matchedIndicators: ["ADMIN_GRANTED"],
				},
			},
		};

		const compiled = compileFindingToNucleiYaml(chainFinding, { steps });
		const doc = parse(compiled.yamlContent) as {
			http: {
				"raw": string[];
				"cookie-reuse": boolean;
				"extractors": { name: string; type: string; internal: boolean; regex: string[] }[];
				"matchers": { type: string; words?: string[] }[];
			}[];
		};

		expect(doc.http[0]?.raw).toHaveLength(2);
		expect(doc.http[0]?.raw[0]).toContain("POST /auth/token HTTP/1.1");
		expect(doc.http[0]?.raw[0]).toContain("Content-Type: application/json");
		expect(doc.http[0]?.raw[0]).toContain("Content-Length: 16");
		expect(doc.http[0]?.raw[1]).toContain("Authorization: Bearer {{authToken}}");
		expect(doc.http[0]?.["cookie-reuse"]).toBe(true);
		expect(doc.http[0]?.extractors).toHaveLength(2);
		expect(doc.http[0]?.extractors[0]?.name).toBe("authToken");
		expect(doc.http[0]?.extractors[1]?.regex).toEqual(["sid=([^;\\s]+)"]);
		expect(doc.http[0]?.matchers[1]?.words).toEqual(["ADMIN_GRANTED"]);
	});

	it("rejects non-Confirmed or evidence-less findings", () => {
		expect(() => compileFindingToNucleiYaml({ ...CONFIRMED_FINDING, status: "Suspected" })).toThrow("Only Confirmed");
		expect(() => compileFindingToNucleiYaml({ ...CONFIRMED_FINDING, evidence: undefined })).toThrow("VerificationEvidence");
	});

	it("writes template to disk and invokes nuclei -validate -t <path>", async () => {
		let capturedCmd: string[] = [];
		const written = await writeAndValidateNucleiTemplate(CONFIRMED_FINDING, TEMP_DIR, {
			runCmd: (cmd) => {
				capturedCmd = cmd;
				return Promise.resolve({ exitCode: 0, stdout: "All templates validated successfully", stderr: "", timedOut: false });
			},
		});

		expect(capturedCmd).toEqual(["nuclei", "-validate", "-duc", "-t", written.filePath]);
		expect(written.validation.valid).toBe(true);
		expect(await Bun.file(written.filePath).exists()).toBe(true);
	});

	it("validates generated template with real nuclei binary when installed", async () => {
		const nucleiPath = Bun.which("nuclei");
		if (!nucleiPath) {
			return;
		}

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

	it("adds a fallback DSL matcher when no word indicators exist and passes nuclei -validate", async () => {
		const statusLengthFinding: VulnerabilityFinding = {
			...CONFIRMED_FINDING,
			id: "diff-dsl-1",
			title: "Status And Length Transition",
			category: "idor",
			evidence: {
				...CONFIRMED_FINDING.evidence!,
				baseline: { ...CONFIRMED_FINDING.evidence!.baseline, status: 403, bodyLength: 20 },
				probeResponse: { ...CONFIRMED_FINDING.evidence!.probeResponse, status: 200, bodyLength: 180 },
				diff: {
					statusDelta: -203,
					lengthDelta: 160,
					latencyDeltaMs: 1,
					structureHashChanged: true,
					reflectionMatched: false,
					matchedIndicators: [],
				},
			},
		};

		const compiled = compileFindingToNucleiYaml(statusLengthFinding);
		const doc = parse(compiled.yamlContent) as {
			http: { matchers: { type: string; dsl?: string[] }[] }[];
		};
		expect(doc.http[0]?.matchers[1]?.type).toBe("dsl");
		expect(doc.http[0]?.matchers[1]?.dsl).toEqual(["status_code != 403", "len(body) != 20"]);

		if (Bun.which("nuclei")) {
			const written = await writeAndValidateNucleiTemplate(statusLengthFinding, TEMP_DIR, {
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
		}
	});
});
