import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	FindingReproductionSchema,
	ToolEvidenceSchema,
	VerificationCriteriaSchema,
	VerificationEvidenceSchema,
	VulnerabilityFindingSchema,
} from "@/utils/index.ts";



const request = { method: "GET" as const, url: "https://app.test/health", headers: {} };
const snapshot = { status: 200, bodyLength: 2, latencyMs: 1, structureHash: "plain", headers: {}, bodySnippet: "ok" };
const evidence = {
	baseline: snapshot,
	probeRequest: request,
	probeResponse: snapshot,
	diff: { statusDelta: 0, lengthDelta: 0, latencyDeltaMs: 0, structureHashChanged: false, reflectionMatched: false, matchedIndicators: [] },
	curlCommand: "curl https://app.test/health",
};
const toolEvidence = {
	tool: "nmap" as const,
	checks: ["ftp-anon"],
	output: "Anonymous FTP login allowed (FTP code 230)",
	commands: ["nmap -Pn -p 21 --script ftp-anon 10.0.0.5"],
	verificationCriteria: { pass: ["ftp-anon reports anonymous login"], fail: ["FTP code 530"] },
};
const finding: VulnerabilityFinding = {
	id: "review",
	title: "Response review",
	severity: "info",
	status: "Suspected",
	category: "other",
	endpointUrl: request.url,
	description: "Review captured data",
	source: "heuristic",
	detectedAt: "2026-12-12T00:00:00Z",
	evidence,
};



describe("finding report schemas", () => {
	it("preserves new metadata and still accepts legacy findings without it", () => {
		expect(VulnerabilityFindingSchema.parse(finding)).toEqual(finding);
		const extended = {
			...finding,
			reproduction: { ...request, curlCommand: evidence.curlCommand },
			evidence: {
				...evidence,
				baselineStatus: 200,
				baselineLength: 2,
				probeStatus: 200,
				probeLength: 2,
				contentType: "text/plain",
				bodySnippet: "ok",
				extracted: ["observed output"],
				verificationCriteria: { pass: ["Captured evidence supports the finding"], fail: ["Same behavior in baseline"] },
			},
		};
		expect(VulnerabilityFindingSchema.parse(JSON.parse(JSON.stringify(extended)))).toEqual(extended);
		expect(VulnerabilityFindingSchema.parse({ ...finding, evidence: undefined }).reproduction).toBeUndefined();
	});

	it("accepts scanner tool evidence and rejects unbounded or incomplete entries", () => {
		const scanned = { ...finding, source: "nmap" as const, evidence: undefined, toolEvidence };
		expect(VulnerabilityFindingSchema.parse(JSON.parse(JSON.stringify(scanned)))).toEqual({ ...scanned, evidence: undefined });
		const httpTool = { ...toolEvidence, tool: "nuclei" as const, status: 200, headers: { "Content-Type": "text/plain" }, request: "GET / HTTP/1.1", extracted: ["v1"], matcherName: "word" };
		expect(ToolEvidenceSchema.parse(httpTool)).toEqual(httpTool);
		for (const fields of [{ tool: "httpx" }, { checks: [] }, { output: "a".repeat(251) }, { request: "a".repeat(251) }, { commands: [" "] }, { status: 2.5 }, { verificationCriteria: { pass: [], fail: ["x"] } }]) {
			expect(ToolEvidenceSchema.safeParse({ ...toolEvidence, ...fields }).success).toBe(false);
		}
	});

	it("rejects malformed summaries, criteria, and stored requests", () => {
		for (const fields of [{ bodySnippet: "a".repeat(251) }, { baselineLength: -1 }, { probeLength: "2" }, { probeStatus: Infinity }, { extracted: [123] }]) {
			expect(VerificationEvidenceSchema.safeParse({ ...evidence, ...fields }).success).toBe(false);
		}
		expect(VerificationCriteriaSchema.safeParse({ pass: [], fail: ["review"] }).success).toBe(false);
		expect(VerificationCriteriaSchema.safeParse({ pass: ["review"], fail: [" "] }).success).toBe(false);
		expect(FindingReproductionSchema.safeParse({ ...request, curlCommand: " " }).success).toBe(false);
		expect(FindingReproductionSchema.safeParse({ ...request, headers: { audit: 42 }, curlCommand: "curl" }).success).toBe(false);
	});
});
