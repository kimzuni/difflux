import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	parseNucleiJsonl,
	resolveNucleiTags,
	runNucleiScan,
} from "@/scanners/index.ts";
import {
	type ServiceNode,
} from "@/types/index.ts";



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
	it("maps technologies and services into deduplicated Nuclei tags", () => {
		const services: ServiceNode[] = [
			{
				host: "app.local",
				port: 8080,
				protocol: "tcp",
				service: "http",
				product: "Apache httpd",
				isHttp: true,
				scheme: "http",
				technologies: ["apache"],
			},
		];

		const tags = resolveNucleiTags(["Express", "nginx", "unknown-stack"], services, ["cve"]);
		expect(tags).toEqual(["apache", "cve", "express", "misconfig", "nginx", "nodejs"]);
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
	});

	it("invokes nuclei with dynamically mapped -tags, headers, and cookies", async () => {
		let capturedCmd: string[] = [];
		const result = await runNucleiScan("http://app.local:8080", {
			technologies: ["nginx", "express"],
			headers: { Authorization: "Bearer tok" },
			cookies: ["sid=1"],
			runCmd: (cmd) => {
				capturedCmd = cmd;
				return Promise.resolve({
					exitCode: 0,
					stdout: SAMPLE_NUCLEI_JSONL,
					stderr: "",
					timedOut: false,
				});
			},
		});

		expect(capturedCmd).toEqual([
			"nuclei",
			"-jsonl",
			"-silent",
			"-u",
			"http://app.local:8080",
			"-tags",
			"express,misconfig,nginx,nodejs",
			"-H",
			"Authorization: Bearer tok",
			"-H",
			"Cookie: sid=1",
		]);
		expect(result.warnings).toEqual([]);
		expect(result.findings).toHaveLength(2);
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
		expect(capturedCmd).toEqual(["nuclei", "-jsonl", "-silent", "-u", "http://app.local:8080", "-t", "./templates/difflux-poc.yaml"]);
		expect(okRes.findings).toEqual([]);

		const errRes = await runNucleiScan("http://app.local:8080", {
			runCmd: () => Promise.reject(new Error("spawn ENOENT")),
		});
		expect(errRes.findings).toEqual([]);
		expect(errRes.warnings[0]).toContain("spawn ENOENT");
	});
});
