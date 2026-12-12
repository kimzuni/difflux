import {
	afterAll,
	beforeAll,
	describe,
	expect,
	it,
} from "bun:test";

import {
	type TargetScope,
} from "@/types/index.ts";
import {
	classifyDifferentialResult,
	computeDifferentialMetrics,
	recordBaseline,
	ScopeViolationError,
	verifyDifferentialProbe,
} from "@/verifier/index.ts";



let server: ReturnType<typeof Bun.serve>;
let baseUrl: string;
let scope: TargetScope;



beforeAll(() => {
	server = Bun.serve({
		hostname: "127.0.0.1",
		port: 0,
		async fetch(req) {
			const url = new URL(req.url);

			if (url.pathname === "/search") {
				const q = url.searchParams.get("q") ?? "";
				return new Response(`<html><body><p>Results for ${q}</p></body></html>`, {
					status: 200,
					headers: { "Content-Type": "text/html" },
				});
			}

			if (url.pathname === "/search-escaped") {
				const q = (url.searchParams.get("q") ?? "")
					.replace(/&/g, "&amp;")
					.replace(/</g, "&lt;")
					.replace(/>/g, "&gt;")
					.replace(/"/g, "&quot;")
					.replace(/'/g, "&#39;");
				return new Response(`<html><body><p>Results for ${q}</p></body></html>`, {
					status: 200,
					headers: { "Content-Type": "text/html" },
				});
			}

			if (url.pathname === "/items") {
				const id = url.searchParams.get("id") ?? "1";
				if (id.includes("'")) {
					return new Response("Internal Error: SQL syntax error near quote", {
						status: 500,
						headers: { "Content-Type": "text/plain" },
					});
				}
				return new Response(JSON.stringify({ id: Number(id) || 1, ts: Date.now() }), {
					status: 200,
					headers: { "Content-Type": "application/json" },
				});
			}

			if (url.pathname === "/slow") {
				if (url.searchParams.get("probe") === "1") {
					await Bun.sleep(100);
				}
				return new Response(JSON.stringify({ ok: true }), {
					status: 200,
					headers: { "Content-Type": "application/json" },
				});
			}

			if (url.pathname === "/static") {
				return new Response(JSON.stringify({ status: "ok", requestId: Math.floor(Math.random() * 100000) }), {
					status: 200,
					headers: { "Content-Type": "application/json" },
				});
			}

			if (url.pathname === "/external-redirect") {
				return new Response(null, {
					status: 302,
					headers: { Location: "https://evil.example.com/steal" },
				});
			}

			if (url.pathname === "/debug-404") {
				return new Response("Page not found (404)\nUsing the URLconf defined in app.urls, Django tried these URL patterns:\nadmin/", {
					status: 404,
					headers: { "Content-Type": "text/plain" },
				});
			}

			return new Response("Not Found", { status: 404 });
		},
	});

	baseUrl = `http://127.0.0.1:${server.port}`;
	scope = {
		rawTarget: baseUrl,
		allowedHosts: ["127.0.0.1"],
		allowedCidrs: ["127.0.0.1/32"],
		allowedPorts: [server.port!],
		allowSubdomains: false,
	};
});

afterAll(async () => {
	await server.stop(true);
});



describe("differential HTTP verifier", () => {
	it("confirms unencoded HTML-context reflection and downgrades escaped or alphanumeric-only reflection to Suspected", async () => {
		const rawToken = "difflux\"'<>1";
		const unencodedRes = await verifyDifferentialProbe({
			scope,
			baselineRequest: { method: "GET", url: `${baseUrl}/search?q=normal`, headers: {} },
			probeRequest: { method: "GET", url: `${baseUrl}/search?q=${encodeURIComponent(rawToken)}`, headers: {} },
			reflectionToken: rawToken,
		});
		expect(unencodedRes.status).toBe("Confirmed");
		expect(unencodedRes.evidence.verdict).toEqual({ status: unencodedRes.status, reason: unencodedRes.reason });
		expect(unencodedRes.evidence.baselineRequest?.url).toBe(`${baseUrl}/search?q=normal`);
		expect(unencodedRes.evidence.diff.reflectionMatched).toBe(true);
		expect(unencodedRes.evidence.diff.unencodedReflection).toBe(true);

		const escapedRes = await verifyDifferentialProbe({
			scope,
			baselineRequest: { method: "GET", url: `${baseUrl}/search-escaped?q=normal`, headers: {} },
			probeRequest: { method: "GET", url: `${baseUrl}/search-escaped?q=${encodeURIComponent(rawToken)}`, headers: {} },
			reflectionToken: rawToken,
		});
		expect(escapedRes.status).toBe("Suspected");
		expect(escapedRes.evidence.verdict).toEqual({ status: escapedRes.status, reason: escapedRes.reason });
		expect(escapedRes.evidence.diff.reflectionMatched).toBe(true);
		expect(escapedRes.evidence.diff.unencodedReflection).toBe(false);

		const alnumToken = "difflux_probe_9981";
		const alnumRes = await verifyDifferentialProbe({
			scope,
			baselineRequest: { method: "GET", url: `${baseUrl}/search?q=normal`, headers: {} },
			probeRequest: { method: "GET", url: `${baseUrl}/search?q=${alnumToken}`, headers: {} },
			reflectionToken: alnumToken,
		});
		expect(alnumRes.status).toBe("Suspected");
		expect(alnumRes.evidence.diff.reflectionMatched).toBe(true);
		expect(alnumRes.evidence.diff.unencodedReflection).toBe(false);
		expect(alnumRes.evidence.curlCommand).toContain(alnumToken);
	});

	it("confirms status and error-indicator transitions against baseline", async () => {
		const res = await verifyDifferentialProbe({
			scope,
			baselineRequest: { method: "GET", url: `${baseUrl}/items?id=1`, headers: {} },
			probeRequest: { method: "GET", url: `${baseUrl}/items?id=1'`, headers: {} },
			expectedIndicators: ["SQL syntax"],
		});

		expect(res.status).toBe("Confirmed");
		expect(res.evidence.diff.statusDelta).toBe(300);
		expect(res.evidence.diff.structureHashChanged).toBe(true);
		expect(res.evidence.diff.matchedIndicators).toEqual(["SQL syntax"]);
	});

	it("confirms time-based latency deltas exceeding the configured threshold", async () => {
		const res = await verifyDifferentialProbe({
			scope,
			baselineRequest: { method: "GET", url: `${baseUrl}/slow`, headers: {} },
			probeRequest: { method: "GET", url: `${baseUrl}/slow?probe=1`, headers: {} },
			timeDelayThresholdMs: 60,
		});

		expect(res.status).toBe("Confirmed");
		expect(res.evidence.diff.latencyDeltaMs).toBeGreaterThanOrEqual(60);
	});

	it("marks identical JSON shapes with changing dynamic numbers as FalsePositive", async () => {
		const baselineRequest = { method: "GET" as const, url: `${baseUrl}/static`, headers: { "X-Audit": "baseline" } };
		const probeRequest = { ...baselineRequest, url: `${baseUrl}/static?probe=1`, headers: { "X-Audit": "probe" } };
		const baseline = await recordBaseline(baselineRequest, { scope });
		const res = await verifyDifferentialProbe({
			scope,
			baselineRequest,
			probeRequest,
			baseline,
			expectedIndicators: ["SQL syntax"],
		});

		expect(res.status).toBe("FalsePositive");
		expect(res.evidence.verdict).toEqual({ status: res.status, reason: res.reason });
		baselineRequest.headers["X-Audit"] = "changed";
		probeRequest.headers["X-Audit"] = "changed";
		baseline.snapshot.headers["content-type"] = "changed";
		expect(res.evidence.baselineRequest?.headers["X-Audit"]).toBe("baseline");
		expect(res.evidence.probeRequest.headers["X-Audit"]).toBe("probe");
		expect(res.evidence.baseline.headers["content-type"]).toContain("application/json");
		expect(res.evidence.diff.structureHashChanged).toBe(false);
		expect(res.evidence.diff.statusDelta).toBe(0);
	});

	it("blocks out-of-scope redirects during differential probing", async () => {
		let caught: unknown;
		try {
			await verifyDifferentialProbe({
				scope,
				baselineRequest: { method: "GET", url: `${baseUrl}/static`, headers: {} },
				probeRequest: { method: "GET", url: `${baseUrl}/external-redirect`, headers: {} },
			});
		} catch (error) {
			caught = error;
		}
		expect(caught).toBeInstanceOf(ScopeViolationError);
	});

	it("classifies status/length structure changes and server error transitions accurately", () => {
		expect(classifyDifferentialResult(
			{ statusDelta: -203, lengthDelta: 20, latencyDeltaMs: 1, structureHashChanged: true, reflectionMatched: false, matchedIndicators: [] },
			403,
			200,
		).status).toBe("Suspected");

		expect(classifyDifferentialResult(
			{ statusDelta: 0, lengthDelta: 250, latencyDeltaMs: 1, structureHashChanged: true, reflectionMatched: false, matchedIndicators: [] },
			200,
			200,
		).status).toBe("Suspected");

		const serverErr = classifyDifferentialResult(
			{ statusDelta: 300, lengthDelta: 40, latencyDeltaMs: 1, structureHashChanged: true, reflectionMatched: false, matchedIndicators: [] },
			200,
			500,
		);
		expect(serverErr.status).toBe("Suspected");
		expect(serverErr.reason).toContain("without explicit error signature");
	});

	it("filters plain 2xx -> 404 transitions as FalsePositive while preserving indicators, reflection, and 403", () => {
		const plain404 = classifyDifferentialResult(
			{ statusDelta: 204, lengthDelta: 150, latencyDeltaMs: 1, structureHashChanged: true, reflectionMatched: false, matchedIndicators: [] },
			200,
			404,
		);
		expect(plain404.status).toBe("FalsePositive");
		expect(plain404.reason).toContain("404 Not Found");

		const indicator404 = classifyDifferentialResult(
			{ statusDelta: 204, lengthDelta: 150, latencyDeltaMs: 1, structureHashChanged: true, reflectionMatched: false, matchedIndicators: ["Traceback"] },
			200,
			404,
		);
		expect(indicator404.status).toBe("Confirmed");

		const reflected404 = classifyDifferentialResult(
			{ statusDelta: 204, lengthDelta: 150, latencyDeltaMs: 1, structureHashChanged: true, reflectionMatched: true, unencodedReflection: true, matchedIndicators: [] },
			200,
			404,
		);
		expect(reflected404.status).toBe("Confirmed");

		const escapedReflected404 = classifyDifferentialResult(
			{ statusDelta: 204, lengthDelta: 150, latencyDeltaMs: 1, structureHashChanged: true, reflectionMatched: true, unencodedReflection: false, matchedIndicators: [] },
			200,
			404,
		);
		expect(escapedReflected404.status).toBe("Suspected");

		const forbidden403 = classifyDifferentialResult(
			{ statusDelta: 203, lengthDelta: 40, latencyDeltaMs: 1, structureHashChanged: true, reflectionMatched: false, matchedIndicators: [] },
			200,
			403,
		);
		expect(forbidden403.status).toBe("Suspected");

		const error500 = classifyDifferentialResult(
			{ statusDelta: 300, lengthDelta: 40, latencyDeltaMs: 1, structureHashChanged: true, reflectionMatched: false, matchedIndicators: [] },
			200,
			500,
		);
		expect(error500.status).toBe("Suspected");
	});

	it("suppresses plain HTTP 200 -> 404 probes end-to-end but preserves 404 debug route leaks without explicit indicators", async () => {
		const plainRes = await verifyDifferentialProbe({
			scope,
			baselineRequest: { method: "GET", url: `${baseUrl}/static`, headers: {} },
			probeRequest: { method: "GET", url: `${baseUrl}/does-not-exist`, headers: {} },
		});
		expect(plainRes.status).toBe("FalsePositive");

		const debugRes = await verifyDifferentialProbe({
			scope,
			baselineRequest: { method: "GET", url: `${baseUrl}/static`, headers: {} },
			probeRequest: { method: "GET", url: `${baseUrl}/debug-404`, headers: {} },
		});
		expect(debugRes.status).toBe("Confirmed");
		expect(debugRes.evidence.diff.matchedIndicators).toContain("using the urlconf defined in");
	});

	it("computes differential metrics excluding indicators already present in baseline", () => {
		const baseline = {
			body: "Welcome error-baseline",
			snapshot: { status: 200, bodyLength: 22, latencyMs: 10, structureHash: "h1", headers: {} },
		};
		const probe = {
			body: "Welcome error-baseline and NEW_SQL_ERR difflux_tok",
			snapshot: { status: 500, bodyLength: 50, latencyMs: 35, structureHash: "h2", headers: {} },
		};

		const diff = computeDifferentialMetrics(baseline, probe, {
			reflectionToken: "difflux_tok",
			expectedIndicators: ["error-baseline", "new_sql_err", "  "],
		});
		expect(diff.statusDelta).toBe(300);
		expect(diff.lengthDelta).toBe(28);
		expect(diff.latencyDeltaMs).toBe(25);
		expect(diff.structureHashChanged).toBe(true);
		expect(diff.reflectionMatched).toBe(true);
		expect(diff.matchedIndicators).toEqual(["new_sql_err"]);
	});
});
