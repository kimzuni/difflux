import {
	describe,
	expect,
	it,
	mock,
} from "bun:test";
import {
	rejects,
} from "node:assert/strict";

import {
	executeHypothesisChain,
} from "@/ai/index.ts";
import {
	buildAttackSurfaceGraph,
} from "@/graph/index.ts";
import {
	buildSeedEndpoint,
} from "@/orchestrator/index.ts";
import {
	type HttpRequestSpec,
	type TargetScope,
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	filterVerificationFindings,
	MAX_ENDPOINT_REQUESTS,
	MAX_PARAMETER_REQUESTS,
	MIN_PROBE_INTERVAL_MS,
	onProbeBlocked,
	runHeuristicVerification,
	sendScopedRequest,
	setProbeIntervalForTesting,
	verifyDifferentialProbe,
} from "@/verifier/index.ts";



const target = "https://app.test";
const request: HttpRequestSpec = { method: "GET", url: `${target}/search?q=normal`, headers: {} };



function createScope(): TargetScope {
	return { rawTarget: target, allowedHosts: ["app.test"], allowedCidrs: [], allowedPorts: [443], allowSubdomains: false };
}

describe("probe dispatch gate", () => {
	it("caps each parameter across query values, methods, case, and path encoding without starving other parameters", async () => {
		const scope = createScope();
		const fetchFn = mock(() => Promise.resolve(new Response("ok")));
		const paths = ["search", "%73earch/", "SEARCH", "search//"];
		const results = await Promise.allSettled(Array.from({ length: 8 }, (_, index) => sendScopedRequest({
			...request,
			url: `${target}/${paths[index % paths.length]}?q=${index}`,
			method: index % 2 ? "POST" : "GET",
		}, { scope, fetchFn })));
		expect(results.filter((result) => result.status === "fulfilled")).toHaveLength(MAX_PARAMETER_REQUESTS);
		await rejects(sendScopedRequest(request, { scope, fetchFn }), /parameter request cap \(5\) for "q"/);
		await sendScopedRequest({ ...request, url: `${target}/search?id=1` }, { scope, fetchFn });
		await sendScopedRequest(request, { scope: createScope(), fetchFn });
		expect(fetchFn).toHaveBeenCalledTimes(MAX_PARAMETER_REQUESTS + 2);
	});

	it("honors a parameter hint only when that parameter is sent and shares unattributed requests", async () => {
		const scope = createScope();
		const fetchFn = mock(() => Promise.resolve(new Response("ok")));
		const multi = { ...request, url: `${target}/search?a=1&b=2` };
		for (let index = 0; index < MAX_PARAMETER_REQUESTS; index++) await sendScopedRequest(multi, { scope, fetchFn, parameter: "a" });
		await rejects(sendScopedRequest(multi, { scope, fetchFn, parameter: "A" }), /parameter request cap \(5\) for "a"/);
		await sendScopedRequest(multi, { scope, fetchFn, parameter: "b" });
		for (let index = 0; index < MAX_PARAMETER_REQUESTS; index++) await sendScopedRequest(multi, { scope, fetchFn, parameter: `ghost${index}` });
		await rejects(sendScopedRequest(multi, { scope, fetchFn }), /parameter request cap \(5\) for "\*"/);
		expect(fetchFn).toHaveBeenCalledTimes(MAX_PARAMETER_REQUESTS * 2 + 1);
	});

	it("enforces an endpoint-wide ceiling when parameter names or numeric path IDs rotate", async () => {
		const scope = createScope();
		const fetchFn = mock(() => Promise.resolve(new Response("ok")));
		const results = await Promise.allSettled(Array.from({ length: MAX_ENDPOINT_REQUESTS + 3 }, (_, index) => sendScopedRequest({
			...request,
			url: `${target}/items/${index + 1}?field${index}=1`,
		}, { scope, fetchFn })));
		expect(results.filter((result) => result.status === "fulfilled")).toHaveLength(MAX_ENDPOINT_REQUESTS);
		const rejected = results.find((result): result is PromiseRejectedResult => result.status === "rejected");
		expect(String(rejected?.reason)).toContain("endpoint request cap (20)");
		await sendScopedRequest({ ...request, url: `${target}/items/new?field0=1` }, { scope, fetchFn });
		expect(fetchFn).toHaveBeenCalledTimes(MAX_ENDPOINT_REQUESTS + 1);
	});

	it("does not charge rejected requests to the endpoint ceiling and isolates other endpoints", async () => {
		const scope = createScope();
		const fetchFn = mock(() => Promise.resolve(new Response("ok")));
		for (let index = 0; index < MAX_PARAMETER_REQUESTS; index++) await sendScopedRequest(request, { scope, fetchFn });
		const blocked: string[] = [];
		onProbeBlocked(scope, (message) => blocked.push(message));
		for (let index = 0; index < 3; index++) await rejects(sendScopedRequest(request, { scope, fetchFn }), /parameter request cap/);
		expect(blocked).toHaveLength(3);
		expect(blocked[0]).toBe(`Policy gate blocked GET ${target}/search?q=normal: Probe policy blocked request: parameter request cap (5) for "q"`);
		const remaining = MAX_ENDPOINT_REQUESTS - MAX_PARAMETER_REQUESTS;
		for (let index = 0; index < remaining; index++) await sendScopedRequest({ ...request, url: `${target}/search?p${index}=1` }, { scope, fetchFn });
		await rejects(sendScopedRequest({ ...request, url: `${target}/search?fresh=1` }, { scope, fetchFn }), /endpoint request cap \(20\)/);
		await sendScopedRequest({ ...request, url: `${target}/other?q=1` }, { scope, fetchFn });
		expect(fetchFn).toHaveBeenCalledTimes(MAX_ENDPOINT_REQUESTS + 1);
	});

	it("bypasses content policy and request caps for relaxPolicy scopes while still enforcing scope", async () => {
		const scope: TargetScope = { ...createScope(), relaxPolicy: true };
		const fetchFn = mock(() => Promise.resolve(new Response("ok")));
		for (let index = 0; index < MAX_PARAMETER_REQUESTS + 3; index++) await sendScopedRequest(request, { scope, fetchFn });
		await sendScopedRequest({ ...request, method: "DELETE", url: `${target}/delete/item` }, { scope, fetchFn });
		await sendScopedRequest({ ...request, headers: { "X-Probe": "DROP TABLE items" } }, { scope, fetchFn });
		expect(fetchFn).toHaveBeenCalledTimes(MAX_PARAMETER_REQUESTS + 5);
		await rejects(sendScopedRequest({ ...request, url: "https://outside.test" }, { scope, fetchFn }), /scope/);
	});

	it("rate limits dispatch while excluding gate waits from response latency", async () => {
		const scope = createScope();
		const starts: number[] = [];
		const fetchFn = () => {
			starts.push(performance.now());
			return Promise.resolve(new Response("stable"));
		};
		setProbeIntervalForTesting(MIN_PROBE_INTERVAL_MS);
		try {
			const result = await verifyDifferentialProbe({ scope, baselineRequest: request, probeRequest: request, fetchFn, timeDelayThresholdMs: 100 });
			expect(starts[1]! - starts[0]!).toBeGreaterThanOrEqual(MIN_PROBE_INTERVAL_MS - 5);
			expect(result.status).toBe("FalsePositive");
			expect(result.evidence.probeResponse.latencyMs).toBeLessThan(100);
		} finally {
			setProbeIntervalForTesting(0);
		}
	});

	it("rejects unsafe requests before fetch and checks each redirect hop", async () => {
		const scope = createScope();
		const fetchFn = mock(() => Promise.resolve(new Response("ok")));
		await rejects(sendScopedRequest({ ...request, headers: { "X-Probe": "DROP TABLE items" } }, { scope, fetchFn }), /destructive/);
		await rejects(sendScopedRequest({ ...request, url: "https://outside.test" }, { scope, fetchFn }), /scope/);
		expect(fetchFn).not.toHaveBeenCalled();
		for (const location of ["https://outside.test", "/search?q=DROP%20TABLE%20items"]) {
			const redirectFetch = mock(() => Promise.resolve(new Response(null, { status: 302, headers: { Location: location } })));
			await rejects(sendScopedRequest(request, { scope: createScope(), fetchFn: redirectFetch }));
			expect(redirectFetch).toHaveBeenCalledTimes(1);
		}
	});

	it("counts redirect hops and failed requests without refunding the budget", async () => {
		const scope = createScope();
		const fetchFn = mock(() => Promise.resolve(new Response(null, { status: 302, headers: { Location: "/search?q=next" } })));
		await rejects(sendScopedRequest(request, { scope, fetchFn, maxRedirects: 10 }), /parameter request cap/);
		expect(fetchFn).toHaveBeenCalledTimes(MAX_PARAMETER_REQUESTS);
		const failedScope = createScope();
		const failingFetch = mock(() => Promise.reject(new Error("connection failed")));
		await Promise.allSettled(Array.from({ length: MAX_PARAMETER_REQUESTS }, () => sendScopedRequest(request, { scope: failedScope, fetchFn: failingFetch })));
		await rejects(sendScopedRequest(request, { scope: failedScope, fetchFn: failingFetch }), /parameter request cap/);
		expect(failingFetch).toHaveBeenCalledTimes(MAX_PARAMETER_REQUESTS);
	});

	it("surfaces credential-policy failures through existing pipeline warnings", async () => {
		const graph = buildAttackSurfaceGraph({ target, endpoints: [buildSeedEndpoint(`${target}/login?password=guess`)] });
		const fetchFn = mock(() => Promise.resolve(new Response("ok")));
		const result = await runHeuristicVerification(graph, { scope: createScope(), fetchFn, customTemplates: [] });
		expect(result.findings).toEqual([]);
		expect(result.warnings[0]).toContain("credential submission");
		expect(fetchFn).not.toHaveBeenCalled();
	});

	it("blocks unsafe AI chain setup steps before any network dispatch", async () => {
		const fetchFn = mock(() => Promise.resolve(new Response("ok")));
		await rejects(executeHypothesisChain({
			title: "Rejected setup",
			category: "other",
			severity: "info",
			targetEndpoint: request.url,
			rationale: "Exercise the policy boundary",
			steps: [
				{ name: "unsafe setup", method: "DELETE", url: request.url },
				{ name: "read", method: "GET", url: request.url },
			],
			expectedIndicators: [],
		}, { scope: createScope(), fetchFn }), /state-mutating HTTP method/);
		expect(fetchFn).not.toHaveBeenCalled();
	});

	it("rejects absent, forged, modified, and cross-scope AI evidence", async () => {
		const scope = createScope();
		const probeRequest = { ...request, url: `${target}/docs/panel` };
		const verified = await verifyDifferentialProbe({ scope, baselineRequest: request, probeRequest, expectedIndicators: ["Welcome"], fetchFn: (url) => Promise.resolve(new Response(url.includes("/docs/") ? "Welcome" : "Ready")) });
		const finding: VulnerabilityFinding = { id: "ai", title: "Document exposure", status: verified.status, category: "misconfig", severity: "low", endpointUrl: probeRequest.url, description: verified.reason, source: "ai-chain", evidence: verified.evidence, detectedAt: new Date().toISOString() };
		const fetchFn = mock(() => Promise.resolve(new Response("unrelated control")));
		const logged: string[] = [];
		const rejected = await filterVerificationFindings([{ ...finding, evidence: undefined }, { ...finding, evidence: structuredClone(verified.evidence) }], { scope, fetchFn }, (message) => logged.push(message));
		expect(rejected.findings).toEqual([]);
		expect(logged).toEqual(Array.from({ length: 2 }, () => "Hallucination gate rejected ai: missing or modified executed HTTP evidence"));
		expect(rejected.warnings).toHaveLength(2);
		expect(fetchFn).not.toHaveBeenCalled();
		expect((await filterVerificationFindings([finding], { scope: createScope(), fetchFn })).findings).toEqual([]);
		expect((await filterVerificationFindings([finding], { scope, fetchFn })).findings[0]?.status).toBe("Confirmed");
		verified.evidence.probeResponse.bodySnippet = "changed";
		expect((await filterVerificationFindings([finding], { scope, fetchFn })).findings).toEqual([]);
	});

	it("suppresses catch-all exposures and retains evidence on control failure", async () => {
		const scope = createScope();
		const probeRequest = { ...request, url: `${target}/docs/panel` };
		const fetchFn = (url: string) => Promise.resolve(new Response(url.includes("/docs/") ? "Welcome" : "Ready"));
		const verified = await verifyDifferentialProbe({ scope, baselineRequest: request, probeRequest, expectedIndicators: ["Welcome"], fetchFn });
		const finding: VulnerabilityFinding = { id: "path", title: "Document exposure", status: verified.status, category: "misconfig", severity: "low", endpointUrl: probeRequest.url, description: verified.reason, source: "ai-chain", evidence: verified.evidence, detectedAt: new Date().toISOString() };
		const logged: string[] = [];
		const filtered = await filterVerificationFindings([finding], { scope, fetchFn }, (message) => logged.push(message));
		expect(filtered.findings[0]?.status).toBe("FalsePositive");
		expect(logged).toHaveLength(1);
		expect(logged[0]).toStartWith("Filtered path as FalsePositive (Soft 404: captured response matches missing-path control ");
		expect(filtered.findings[0]?.evidence?.verdict?.reason).toContain("Soft 404");
		expect((await filterVerificationFindings(filtered.findings, { scope, fetchFn })).findings).toEqual(filtered.findings);
		expect(finding.status).toBe("Confirmed");
		const toolFinding = { ...finding, source: "nuclei" as const };
		const failed = await filterVerificationFindings([toolFinding], { scope: createScope(), fetchFn: () => Promise.reject(new Error("offline")) });
		expect(failed.findings[0]).toBe(toolFinding);
		expect(failed.warnings[0]).toContain("offline");
		const unchanged = await filterVerificationFindings([{ ...toolFinding, evidence: undefined }, { ...toolFinding, parameter: "q" }, { ...toolFinding, title: "Missing security header" }], { scope, fetchFn });
		expect(unchanged.findings.every((item) => item.status === "Confirmed")).toBe(true);
	});
});
