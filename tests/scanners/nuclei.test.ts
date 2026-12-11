import {
	mkdtemp,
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
	beforeAll,
	describe,
	expect,
	it,
} from "bun:test";

import {
	parseNucleiJsonl,
	runNucleiScan,
} from "@/scanners/index.ts";



const SAMPLE_NUCLEI_JSONL = [
	JSON.stringify({
		"template-id": "nginx-version-exposure",
		"info": {
			name: "Nginx Version Disclosure",
			severity: "low",
			description: "Server header exposes nginx version.",
			remediation: "Set server_tokens off in nginx.conf.",
			tags: ["nginx", "misconfig", "exposure"],
		},
		"host": "http://app.local:8080",
		"matched-at": "http://app.local:8080/",
		"extracted-results": ["nginx/1.25.4"],
		"timestamp": "2026-12-11T00:00:00.000Z",
	}),
	JSON.stringify({
		"template-id": "custom-reflected-xss",
		"info": {
			name: "Reflected XSS in Search",
			severity: "high",
			tags: "xss,generic",
		},
		"matched-at": "http://app.local:8080/search?q=test",
		"timestamp": "2026-12-11T00:00:01.000Z",
	}),
	"{malformed jsonl line",
].join("\n");



describe("nuclei targeted scanner", () => {
	let populatedDir = "";
	let emptyDir = "";

	beforeAll(async () => {
		populatedDir = await mkdtemp(join(tmpdir(), "difflux-nuclei-pop-"));
		emptyDir = await mkdtemp(join(tmpdir(), "difflux-nuclei-empty-"));
		await Bun.write(join(populatedDir, "sample.yaml"), "id: sample\n");
	});

	afterAll(async () => {
		await rm(populatedDir, { recursive: true, force: true });
		await rm(emptyDir, { recursive: true, force: true });
	});
	it("parses Nuclei JSONL lines into VulnerabilityFinding entries and skips malformed lines", () => {
		const findings = parseNucleiJsonl(SAMPLE_NUCLEI_JSONL);
		expect(findings).toHaveLength(2);

		const first = findings[0];
		expect(first?.id).toBe("nuclei:nginx-version-exposure:1");
		expect(first?.severity).toBe("low");
		expect(first?.status).toBe("Confirmed");
		expect(first?.category).toBe("misconfig");
		expect(first?.source).toBe("nuclei");
		expect(first?.description).toContain("nginx/1.25.4");
		expect(first?.remediation).toBe("Set server_tokens off in nginx.conf.");

		const second = findings[1];
		expect(second?.severity).toBe("high");
		expect(second?.category).toBe("xss");
		expect(second?.endpointUrl).toBe("http://app.local:8080/search?q=test");

		const generic = parseNucleiJsonl(JSON.stringify({
			"template-id": "generic-cve",
			"info": { name: "Generic CVE", severity: "medium", tags: ["cve"] },
			"host": "http://app.local:8080",
		}));
		expect(generic[0]?.category).toBe("nuclei");
	});

	it("invokes nuclei with -duc, dynamically mapped -tags, headers, and cookies", async () => {
		const capturedCmds: string[][] = [];
		const result = await runNucleiScan("http://app.local:8080", {
			technologies: ["nginx", "express"],
			headers: { Authorization: "Bearer tok" },
			cookies: ["sid=1"],
			templatesDir: populatedDir,
			runCmd: (cmd) => {
				capturedCmds.push(cmd);
				return Promise.resolve({
					exitCode: 0,
					stdout: SAMPLE_NUCLEI_JSONL,
					stderr: "",
					timedOut: false,
				});
			},
		});

		expect(capturedCmds).toEqual([[
			"nuclei",
			"-jsonl",
			"-silent",
			"-duc",
			"-u",
			"http://app.local:8080",
			"-tags",
			"express,misconfig,nginx,nodejs",
			"-H",
			"Authorization: Bearer tok",
			"-H",
			"Cookie: sid=1",
		]]);
		expect(result.warnings).toEqual([]);
		expect(result.findings).toHaveLength(2);
	});

	it("bootstraps templates via nuclei -ut when templatesDir is empty or missing", async () => {
		const capturedCmds: string[][] = [];
		const res = await runNucleiScan("http://app.local:8080", {
			templatesDir: emptyDir,
			runCmd: (cmd) => {
				capturedCmds.push(cmd);
				return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
			},
		});
		expect(capturedCmds).toEqual([
			["nuclei", "-ut", "-silent"],
			["nuclei", "-jsonl", "-silent", "-duc", "-u", "http://app.local:8080"],
		]);
		expect(res.warnings).toEqual([]);

		const missingRes = await runNucleiScan("http://app.local:8080", {
			templatesDir: join(emptyDir, "non-existent"),
			runCmd: (cmd) => {
				if (cmd[1] === "-ut") {
					return Promise.reject(new Error("offline"));
				}
				return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
			},
		});
		expect(missingRes.warnings[0]).toContain("nuclei template bootstrap failed: offline");
	});

	it("supports explicit templatePath (-t) and handles execution errors gracefully", async () => {
		let capturedCmd: string[] = [];
		const okRes = await runNucleiScan("http://app.local:8080", {
			templatePath: "./templates/difflux-poc.yaml",
			runCmd: (cmd) => {
				capturedCmd = cmd;
				return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
			},
		});
		expect(capturedCmd).toEqual(["nuclei", "-jsonl", "-silent", "-duc", "-u", "http://app.local:8080", "-t", "./templates/difflux-poc.yaml"]);
		expect(okRes.findings).toEqual([]);

		const errRes = await runNucleiScan("http://app.local:8080", {
			templatesDir: populatedDir,
			runCmd: () => Promise.reject(new Error("spawn ENOENT")),
		});
		expect(errRes.findings).toEqual([]);
		expect(errRes.warnings[0]).toContain("spawn ENOENT");

		const nonZero = await runNucleiScan("http://app.local:8080", {
			templatesDir: populatedDir,
			runCmd: () => Promise.resolve({ exitCode: 1, stdout: "", stderr: "err", timedOut: false }),
		});
		expect(nonZero.findings).toEqual([]);
		expect(nonZero.warnings[0]).toContain("exited with code 1");
	});
});
