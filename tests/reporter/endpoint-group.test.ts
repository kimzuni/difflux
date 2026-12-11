import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	formatDiffSummary,
	formatMergedPaths,
	groupEndpointsForDisplay,
	mapFindingsToEndpoints,
} from "@/reporter/index.ts";
import {
	type EndpointNode,
	type VulnerabilityFinding,
} from "@/types/index.ts";



function makeEndpoint(overrides: Partial<EndpointNode> & { id: string; url: string; path: string }): EndpointNode {
	return {
		method: "GET",
		queryParams: [],
		formFields: [],
		headers: {},
		authRequired: false,
		attackSurfaceScore: 0,
		tags: [],
		source: "katana",
		...overrides,
	};
}

function makeFinding(overrides: Partial<VulnerabilityFinding> & { id: string; endpointUrl: string }): VulnerabilityFinding {
	return {
		title: "Unencoded Parameter Reflection (s)",
		severity: "medium",
		status: "Confirmed",
		category: "xss",
		parameter: "s",
		description: "Reflected canary",
		source: "heuristic",
		detectedAt: "2026-12-11T00:00:00.000Z",
		...overrides,
	};
}



describe("Endpoint display grouping and path formatting", () => {
	it("formats trailing-slash pairs as /path(/) and combines distinct or multi-slash paths", () => {
		expect(formatMergedPaths(["/secret"])).toBe("/secret");
		expect(formatMergedPaths(["/secret", "/secret/"])).toBe("/secret(/)");
		expect(formatMergedPaths(["/secret/", "/secret"])).toBe("/secret(/)");
		expect(formatMergedPaths(["/"])).toBe("/");
		expect(formatMergedPaths(["/a", "/a/", "/b"])).toBe("/a(/), /b");
		expect(formatMergedPaths(["/dup/", "/dup//"])).toBe("/dup/, /dup//");
	});

	it("formats differential summaries across status, length, reflection, indicators, and latency", () => {
		const noEvidence = makeFinding({ id: "f0", endpointUrl: "http://app.local/a" });
		expect(formatDiffSummary(noEvidence)).toBe("");

		const withEvidence = makeFinding({
			id: "f1",
			endpointUrl: "http://app.local/a",
			evidence: {
				baseline: { status: 200, bodyLength: 100, latencyMs: 10, structureHash: "h1", headers: {} },
				probeRequest: { method: "GET", url: "http://app.local/a?s=1", headers: {} },
				probeResponse: { status: 500, bodyLength: 140, latencyMs: 650, structureHash: "h2", headers: {} },
				diff: {
					statusDelta: 300,
					lengthDelta: 40,
					latencyDeltaMs: 640,
					structureHashChanged: true,
					reflectionMatched: true,
					matchedIndicators: ["sql syntax", "mysql", "extra"],
				},
				curlCommand: "curl http://app.local/a?s=1",
			},
		});
		expect(formatDiffSummary(withEvidence)).toBe(" — 200->500, +40B, reflected, indicators=sql syntax,mysql, +640ms");
	});

	it("maps findings by exact URL first and falls back to trailing-slash normalization when needed", () => {
		const epBare = makeEndpoint({ id: "GET:/secret", url: "http://app.local/secret", path: "/secret" });
		const epSlash = makeEndpoint({ id: "GET:/secret/", url: "http://app.local/secret/", path: "/secret/" });
		const epOnlyBare = makeEndpoint({ id: "GET:/only", url: "http://app.local/only", path: "/only" });
		const epInvalid = makeEndpoint({ id: "GET:bad", url: "not-a-url", path: "/bad" });

		const fBare = makeFinding({ id: "f1", endpointUrl: "http://app.local/secret", title: "Bare only" });
		const fSlash = makeFinding({ id: "f2", endpointUrl: "http://app.local/secret/", title: "Slash only" });
		const fFallback = makeFinding({ id: "f3", endpointUrl: "http://app.local/only/", title: "Fallback match" });
		const fUnmapped = makeFinding({ id: "f4", endpointUrl: "http://app.local/missing", title: "Unmapped" });

		const mapped = mapFindingsToEndpoints(
			[epBare, epSlash, epOnlyBare, epInvalid],
			[fBare, fSlash, fFallback, fUnmapped],
		);

		expect(mapped.byEndpointId.get("GET:/secret")?.map((f) => f.title)).toEqual(["Bare only"]);
		expect(mapped.byEndpointId.get("GET:/secret/")?.map((f) => f.title)).toEqual(["Slash only"]);
		expect(mapped.byEndpointId.get("GET:/only")?.map((f) => f.title)).toEqual(["Fallback match"]);
		expect(mapped.unmappedFindings.map((f) => f.title)).toEqual(["Unmapped"]);
	});

	it("merges /path and /path/ when results match, keeps them separate when results differ, and merges distinct paths with identical findings", () => {
		const epSecret = makeEndpoint({
			id: "GET:/secret",
			url: "http://app.local/secret",
			path: "/secret",
			queryParams: ["s"],
			statusCode: 200,
			source: "ffuf",
		});
		const epSecretSlash = makeEndpoint({
			id: "GET:/secret/",
			url: "http://app.local/secret/",
			path: "/secret/",
			queryParams: ["s"],
			statusCode: 200,
			source: "katana",
		});
		const epOtherSameFinding = makeEndpoint({
			id: "GET:/mirror",
			url: "http://app.local/mirror",
			path: "/mirror",
			queryParams: ["s"],
			statusCode: 200,
			source: "katana",
		});
		const epDiffBare = makeEndpoint({
			id: "GET:/diff",
			url: "http://app.local/diff",
			path: "/diff",
			statusCode: 301,
			source: "ffuf",
		});
		const epDiffSlash = makeEndpoint({
			id: "GET:/diff/",
			url: "http://app.local/diff/",
			path: "/diff/",
			queryParams: ["q"],
			statusCode: 200,
			source: "katana",
		});
		const epCleanA = makeEndpoint({ id: "GET:/about", url: "http://app.local/about", path: "/about", statusCode: 200 });
		const epCleanB = makeEndpoint({ id: "GET:/contact", url: "http://app.local/contact", path: "/contact", statusCode: 200 });
		const epCleanSlashA = makeEndpoint({ id: "GET:/docs", url: "http://app.local/docs", path: "/docs" });
		const epCleanSlashB = makeEndpoint({ id: "GET:/docs/", url: "http://app.local/docs/", path: "/docs/" });

		const findings = [
			makeFinding({ id: "f1", endpointUrl: "http://app.local/secret" }),
			makeFinding({ id: "f2", endpointUrl: "http://app.local/secret/" }),
			makeFinding({ id: "f3", endpointUrl: "http://app.local/mirror" }),
			makeFinding({ id: "f4", endpointUrl: "http://app.local/diff/", title: "Different finding", parameter: "q" }),
		];

		const endpoints = [
			epSecret,
			epSecretSlash,
			epOtherSameFinding,
			epDiffBare,
			epDiffSlash,
			epCleanA,
			epCleanB,
			epCleanSlashA,
			epCleanSlashB,
		];
		const { byEndpointId } = mapFindingsToEndpoints(endpoints, findings);
		const groups = groupEndpointsForDisplay(endpoints, byEndpointId);

		const mergedWithFindings = groups.find((g) => g.displayPath === "/secret(/), /mirror");
		expect(mergedWithFindings).toBeDefined();
		expect(mergedWithFindings?.sources).toEqual(["ffuf", "katana"]);
		expect(mergedWithFindings?.findings).toHaveLength(1);

		expect(groups.some((g) => g.displayPath === "/diff" && g.statusCode === 301 && g.findings.length === 0)).toBe(true);
		expect(groups.some((g) => g.displayPath === "/diff/" && g.statusCode === 200 && g.findings.length === 1)).toBe(true);

		expect(groups.some((g) => g.displayPath === "/about")).toBe(true);
		expect(groups.some((g) => g.displayPath === "/contact")).toBe(true);
		expect(groups.some((g) => g.displayPath === "/docs(/)")).toBe(true);
	});
});
