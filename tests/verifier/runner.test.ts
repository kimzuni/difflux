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
} from "@/types/index.ts";
import {
	MAX_ENDPOINT_REQUESTS,
	MIN_PROBE_INTERVAL_MS,
	runHeuristicVerification,
	sendScopedRequest,
	verifyDifferentialProbe,
} from "@/verifier/index.ts";



const target = "https://app.test";
const request: HttpRequestSpec = { method: "GET", url: `${target}/search?q=normal`, headers: {} };



function createScope(): TargetScope {
	return { rawTarget: target, allowedHosts: ["app.test"], allowedCidrs: [], allowedPorts: [443], allowSubdomains: false };
}

describe("probe dispatch gate", () => {
	it("caps concurrent requests across query values, parameter names, methods, and path encoding", async () => {
		const scope = createScope();
		const fetchFn = mock(() => Promise.resolve(new Response("ok")));
		const results = await Promise.allSettled(Array.from({ length: 8 }, (_, index) => sendScopedRequest({
			...request,
			url: `${target}/${index % 2 ? "%73earch/" : "search"}?field${index}=${index}`,
			method: index % 2 ? "POST" : "GET",
		}, { scope, fetchFn })));
		expect(results.filter((result) => result.status === "fulfilled")).toHaveLength(MAX_ENDPOINT_REQUESTS);
		expect(fetchFn).toHaveBeenCalledTimes(MAX_ENDPOINT_REQUESTS);
		await rejects(sendScopedRequest(request, { scope, fetchFn }), /endpoint request cap/);
		await sendScopedRequest(request, { scope: createScope(), fetchFn });
		expect(fetchFn).toHaveBeenCalledTimes(MAX_ENDPOINT_REQUESTS + 1);
	});

	it("rate limits dispatch while excluding gate waits from response latency", async () => {
		const scope = createScope();
		const starts: number[] = [];
		const fetchFn = () => {
			starts.push(performance.now());
			return Promise.resolve(new Response("stable"));
		};
		const result = await verifyDifferentialProbe({ scope, baselineRequest: request, probeRequest: request, fetchFn, timeDelayThresholdMs: 100 });
		expect(starts[1]! - starts[0]!).toBeGreaterThanOrEqual(MIN_PROBE_INTERVAL_MS - 5);
		expect(result.status).toBe("FalsePositive");
		expect(result.evidence.probeResponse.latencyMs).toBeLessThan(100);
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
		await rejects(sendScopedRequest(request, { scope, fetchFn, maxRedirects: 10 }), /endpoint request cap/);
		expect(fetchFn).toHaveBeenCalledTimes(MAX_ENDPOINT_REQUESTS);
		const failedScope = createScope();
		const failingFetch = mock(() => Promise.reject(new Error("connection failed")));
		await Promise.allSettled(Array.from({ length: MAX_ENDPOINT_REQUESTS }, () => sendScopedRequest(request, { scope: failedScope, fetchFn: failingFetch })));
		await rejects(sendScopedRequest(request, { scope: failedScope, fetchFn: failingFetch }), /endpoint request cap/);
		expect(failingFetch).toHaveBeenCalledTimes(MAX_ENDPOINT_REQUESTS);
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
});
