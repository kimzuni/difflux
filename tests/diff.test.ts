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
	buildCurlCommand,
	computeStructureHash,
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
				const delay = url.searchParams.get("probe") === "1";
				if (delay) {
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
	it("confirms reflection when canary token appears only in probe response", async () => {
		const token = "difflux_probe_9981";
		const res = await verifyDifferentialProbe({
			scope,
			baselineRequest: { method: "GET", url: `${baseUrl}/search?q=normal`, headers: {} },
			probeRequest: { method: "GET", url: `${baseUrl}/search?q=${token}`, headers: {} },
			reflectionToken: token,
		});

		expect(res.status).toBe("Confirmed");
		expect(res.evidence.diff.reflectionMatched).toBe(true);
		expect(res.evidence.curlCommand).toContain(token);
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
		const res = await verifyDifferentialProbe({
			scope,
			baselineRequest: { method: "GET", url: `${baseUrl}/static`, headers: {} },
			probeRequest: { method: "GET", url: `${baseUrl}/static?probe=1`, headers: {} },
			expectedIndicators: ["SQL syntax"],
		});

		expect(res.status).toBe("FalsePositive");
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

	it("computes stable structure hashes and generates shell-escaped curl commands", () => {
		const h1 = computeStructureHash("{\"id\":1,\"name\":\"a\"}", "application/json");
		const h2 = computeStructureHash("{\"id\":999,\"name\":\"zzz\"}", "application/json");
		expect(h1).toBe(h2);

		const cmd = buildCurlCommand({
			method: "POST",
			url: "http://app.local/api?q=a'b",
			headers: { "Content-Type": "application/json" },
			body: "{\"x\":\"1'2\"}",
		});
		expect(cmd).toContain("-X POST");
		expect(cmd).toContain("'Content-Type: application/json'");
		expect(cmd).toContain("'http://app.local/api?q=a'\\''b'");
	});
});
