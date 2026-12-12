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
	buildAttackSurfaceGraph,
} from "@/graph/index.ts";
import {
	buildSeedEndpoint,
	runScanPipeline,
	runVerifyPipeline,
} from "@/orchestrator/index.ts";
import {
	type HttpRequestSpec,
	type HttpResponseSnapshot,
	type ScanConfig,
	type TargetScope,
} from "@/types/index.ts";
import {
	matchesMissingPathBaseline,
	recordMissingPathBaseline,
	sendScopedRequest,
} from "@/verifier/index.ts";



const request: HttpRequestSpec = { method: "GET", url: "https://app.test/docs/panel.html", headers: { Accept: "text/html" } };



function createScope(): TargetScope {
	return { rawTarget: "https://app.test", allowedHosts: ["app.test"], allowedCidrs: [], allowedPorts: [443], allowSubdomains: false };
}

function snapshot(body: string, status = 200): HttpResponseSnapshot {
	return { status, bodyLength: body.length, latencyMs: 1, structureHash: "shared-shape", headers: { "content-type": "text/html" }, bodySnippet: body };
}

describe("missing-path controls", () => {
	it("shares concurrent controls by prefix and header context without sharing returned objects", async () => {
		const scope = createScope();
		const fetchFn = mock(() => Promise.resolve(new Response("fallback")));
		const [first, second] = await Promise.all([
			recordMissingPathBaseline(request, { scope, fetchFn }),
			recordMissingPathBaseline({ ...request, url: "https://app.test/docs/other.html" }, { scope, fetchFn }),
		]);
		expect(fetchFn).toHaveBeenCalledTimes(1);
		expect(first.request.url).toMatch(/^https:\/\/app\.test\/docs\/\.difflux-missing-[\da-f-]+\.html$/);
		expect(first.request.method).toBe("GET");
		expect(first.request.headers).toEqual(request.headers);
		expect(first.request.url).toBe(second.request.url);
		first.response.headers.changed = "local";
		expect(second.response.headers.changed).toBeUndefined();
		await recordMissingPathBaseline({ ...request, url: "https://app.test/other/panel.html" }, { scope, fetchFn });
		await recordMissingPathBaseline({ ...request, headers: { Cookie: "sid=second" } }, { scope, fetchFn });
		await recordMissingPathBaseline(request, { scope: createScope(), fetchFn });
		expect(fetchFn).toHaveBeenCalledTimes(4);
	});

	it("keys header context independent of header insertion order", async () => {
		const scope = createScope();
		const fetchFn = mock(() => Promise.resolve(new Response("fallback")));
		const forward = await recordMissingPathBaseline({ ...request, headers: { "Accept": "text/html", "Cookie": "sid=1", "X-Trace": "a" } }, { scope, fetchFn });
		const reversed = await recordMissingPathBaseline({ ...request, headers: { "X-Trace": "a", "Cookie": "sid=1", "Accept": "text/html" } }, { scope, fetchFn });
		expect(fetchFn).toHaveBeenCalledTimes(1);
		expect(reversed.request.url).toBe(forward.request.url);
		await recordMissingPathBaseline({ ...request, headers: { "Accept": "text/html", "Cookie": "sid=2", "X-Trace": "a" } }, { scope, fetchFn });
		expect(fetchFn).toHaveBeenCalledTimes(2);
	});

	it("matches path echoes but preserves different content, status, and content type", () => {
		const controlRequest = { ...request, url: "https://app.test/docs/.difflux-missing-test.html" };
		const response = snapshot(`<p>Unknown path ${new URL(request.url).pathname}</p>`);
		const control = { request: controlRequest, response: snapshot(`<p>Unknown path ${new URL(controlRequest.url).pathname}</p>`) };
		expect(matchesMissingPathBaseline(request, response, control)).toBe(true);
		expect(matchesMissingPathBaseline(request, snapshot("<p>Document contents</p>"), control)).toBe(false);
		for (const status of [403, 404, 500]) {
			expect(matchesMissingPathBaseline(request, { ...response, status }, control)).toBe(false);
		}
		expect(matchesMissingPathBaseline(request, snapshot(""), control)).toBe(false);
		expect(matchesMissingPathBaseline(request, { ...response, headers: { "content-type": "application/json" } }, control)).toBe(false);
	});

	it("compares full-body digests rather than identical truncated snippets or structural hashes", async () => {
		const body = "x".repeat(700);
		const scope = createScope();
		const fetchFn = () => Promise.resolve(new Response(body));
		const captured = await sendScopedRequest(request, { scope, fetchFn });
		const control = await recordMissingPathBaseline(request, { scope, fetchFn });
		expect(captured.snapshot.bodySnippet).toHaveLength(512);
		expect(matchesMissingPathBaseline(request, captured.snapshot, control)).toBe(true);
		const different = await sendScopedRequest(request, { scope, fetchFn: () => Promise.resolve(new Response(`${"x".repeat(699)}y`)) });
		expect(different.snapshot.bodySnippet).toBe(captured.snapshot.bodySnippet);
		expect(matchesMissingPathBaseline(request, different.snapshot, control)).toBe(false);
		expect(matchesMissingPathBaseline(request, { ...captured.snapshot, bodyHash: undefined }, control)).toBe(false);
	});

	it("enforces scope and redirects and caches failures without retrying", async () => {
		const scope = createScope();
		const fetchFn = mock(() => Promise.resolve(new Response(null, { status: 302, headers: { Location: "https://outside.test" } })));
		await rejects(recordMissingPathBaseline({ ...request, url: "https://outside.test" }, { scope, fetchFn }), /scope/);
		expect(fetchFn).not.toHaveBeenCalled();
		await rejects(recordMissingPathBaseline(request, { scope, fetchFn }), /scope/);
		await rejects(recordMissingPathBaseline(request, { scope, fetchFn }), /scope/);
		expect(fetchFn).toHaveBeenCalledTimes(1);
	});

	it("bounds the number of control requests per scope", async () => {
		const scope = createScope();
		const fetchFn = mock(() => Promise.resolve(new Response("fallback")));
		for (let index = 0; index < 20; index++) {
			await recordMissingPathBaseline({ ...request, url: `https://app.test/prefix-${index}/panel` }, { scope, fetchFn });
		}
		await rejects(recordMissingPathBaseline(request, { scope, fetchFn }), /baseline limit/);
		expect(fetchFn).toHaveBeenCalledTimes(20);
	}, 10_000);

	it("filters catch-all results before scan/verify compilation and reporting", async () => {
		const outputDir = await mkdtemp(join(tmpdir(), "difflux-catch-all-"));
		try {
			for (const mode of ["scan", "verify"]) {
				const target = "https://app.test/ready";
				const config: ScanConfig = { target, scope: createScope(), noAi: false, outputDir: join(outputDir, mode), cookies: [], headers: {}, concurrency: 1, timeoutMs: 1000, llm: { baseUrl: "https://llm.test", model: "mock" } };
				const graph = buildAttackSurfaceGraph({ target, endpoints: [buildSeedEndpoint(target)] });
				const dependencies = {
					preloadedGraph: graph,
					fetchFn: (url: string) => Promise.resolve(new Response(url.includes("/docs/") ? "Welcome" : "Ready")),
					llmFetchFn: () => Promise.resolve(new Response(JSON.stringify({ choices: [{ message: { content: JSON.stringify({ hypotheses: [{
						title: "Document exposure",
						category: "misconfig",
						severity: "low",
						targetEndpoint: target,
						rationale: "Check observed document response",
						steps: [{ name: "read", method: "GET", url: "https://app.test/docs/panel" }],
						expectedIndicators: ["Welcome"],
					}] }) } }] }))),
					runCmd: () => Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false }),
				};
				const result = mode === "scan" ? await runScanPipeline(config, dependencies) : await runVerifyPipeline(config, undefined, dependencies);
				expect(result.findings).toHaveLength(1);
				expect(result.findings[0]?.status).toBe("FalsePositive");
				expect(result.metrics?.counts.falsePositivesFiltered).toBe(1);
				expect(result.compiledTemplates).toEqual([]);
				const report = await Bun.file(join(config.outputDir, "report.md")).text();
				expect(report).toContain("False Positives Filtered | 1");
				expect(report).not.toContain("Document exposure");
			}
		} finally {
			await rm(outputDir, { recursive: true, force: true });
		}
	});
});
