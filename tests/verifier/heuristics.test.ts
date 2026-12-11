import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildAttackSurfaceGraph,
} from "@/graph/index.ts";
import {
	assertNonDestructivePayload,
	classifyDifferentialResult,
	computeDifferentialMetrics,
	generateHeuristicProbes,
	getDefaultCustomProbeTemplates,
} from "@/verifier/index.ts";



describe("heuristic probe generator", () => {
	it("validates all entries returned by getDefaultCustomProbeTemplates as non-destructive and well-formed", () => {
		const templates = getDefaultCustomProbeTemplates();
		expect(Array.isArray(templates)).toBe(true);

		for (const tpl of templates) {
			expect(tpl.label.trim().length).toBeGreaterThan(0);
			expect(tpl.value.length).toBeGreaterThan(0);
			expect(() => assertNonDestructivePayload(tpl.value)).not.toThrow();
			if (tpl.expectedIndicators) {
				expect(Array.isArray(tpl.expectedIndicators)).toBe(true);
			}
			if (tpl.matchParam) {
				expect(typeof tpl.matchParam("id")).toBe("boolean");
			}
		}

		const graph = buildAttackSurfaceGraph({
			target: "http://app.local:8080",
			endpoints: [
				{
					id: "GET:http://app.local:8080/check",
					url: "http://app.local:8080/check?id=1&file=sample.txt&q=hello",
					method: "GET",
					path: "/check",
					queryParams: ["id", "file", "q"],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 50,
					tags: [],
					source: "manual",
				},
			],
		});

		const generated = generateHeuristicProbes(graph);
		const expectedCustomCount = ["id", "file", "q"].reduce((sum, paramName) => {
			return sum + templates.filter((tpl) => !tpl.matchParam || tpl.matchParam(paramName)).length;
		}, 0);
		expect(generated.filter((p) => p.id.startsWith("heuristic:custom:")).length).toBe(expectedCustomCount);

		const canaryProbe = generated.find((p) => p.id.startsWith("heuristic:canary:"));
		expect(canaryProbe?.reflectionToken).toBe("difflux\"'<>1");

		const sstiTemplate = templates.find((t) => t.category === "ssti");
		expect(sstiTemplate?.value).toBe("dfx{{7*7}}");
		expect(sstiTemplate?.expectedIndicators).toEqual(["dfx49"]);

		const baseline = {
			body: "<html><body><p>Query: hello</p></body></html>",
			snapshot: { status: 200, bodyLength: 47, latencyMs: 5, structureHash: "h1", headers: {} },
		};
		const escapedProbe = {
			body: "<html><body><p>Query: difflux&quot;&#39;&lt;&gt;1</p></body></html>",
			snapshot: { status: 200, bodyLength: 67, latencyMs: 6, structureHash: "h1", headers: {} },
		};
		const escapedDiff = computeDifferentialMetrics(baseline, escapedProbe, {
			reflectionToken: canaryProbe?.reflectionToken,
		});
		expect(escapedDiff.reflectionMatched).toBe(true);
		expect(escapedDiff.unencodedReflection).toBe(false);
		expect(classifyDifferentialResult(escapedDiff, 200, 200).status).toBe("Suspected");
	});

	it("generates POST form-urlencoded baseline and mutated probe requests for formFields", () => {
		const graph = buildAttackSurfaceGraph({
			target: "http://app.local:8080",
			endpoints: [
				{
					id: "POST:http://app.local:8080/submit",
					url: "http://app.local:8080/submit",
					method: "POST",
					path: "/submit",
					queryParams: [],
					formFields: ["comment", "author"],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 70,
					tags: [],
					source: "katana",
				},
			],
		});

		const probes = generateHeuristicProbes(graph, {
			customTemplates: [],
			tokenFactory: (idx) => `difflux_form_${idx}`,
		});
		expect(probes).toHaveLength(2);
		expect(probes[0]?.baselineRequest.method).toBe("POST");
		expect(probes[0]?.baselineRequest.body).toContain("comment=sample");
		expect(probes[0]?.probeRequest.body).toContain("comment=difflux_form_1");

		const getWithFormGraph = buildAttackSurfaceGraph({
			target: "http://app.local:8080",
			endpoints: [
				{
					id: "GET:http://app.local:8080/search",
					url: "http://app.local:8080/search?s=hi&next=/home",
					method: "GET",
					path: "/search",
					queryParams: ["s", "next"],
					formFields: ["s"],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 50,
					tags: [],
					source: "katana",
				},
			],
		});
		const mixedProbes = generateHeuristicProbes(getWithFormGraph);
		const postFormProbe = mixedProbes.find((p) => p.probeRequest.method === "POST");
		expect(postFormProbe?.baselineRequest.method).toBe("POST");
		expect(mixedProbes.some((p) => p.parameter === "s" && p.category === "path-traversal")).toBe(true);
		expect(mixedProbes.some((p) => p.parameter === "s" && p.title.includes("String boolean tautology"))).toBe(true);
		expect(mixedProbes.some((p) => p.parameter === "next" && p.category === "ssrf")).toBe(true);
	});
});
