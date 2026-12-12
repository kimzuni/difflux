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
	buildAttackSurfaceGraph,
} from "@/graph/index.ts";
import {
	parseKatanaJsonl,
	parseNmapXml,
} from "@/scanners/index.ts";
import {
	type TargetScope,
} from "@/types/index.ts";
import {
	createItemCache,
} from "@/utils/index.ts";
import {
	runHeuristicVerification,
} from "@/verifier/index.ts";



let server: ReturnType<typeof Bun.serve>;
let baseUrl: string;
let scope: TargetScope;



beforeAll(() => {
	server = Bun.serve({
		hostname: "127.0.0.1",
		port: 0,
		fetch(req) {
			const url = new URL(req.url);

			if (url.pathname === "/search") {
				const q = url.searchParams.get("q") ?? "";
				return new Response(`<html><body><h1>Search: ${q}</h1></body></html>`, {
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
				return new Response(`<html><body><h1>Search: ${q}</h1></body></html>`, {
					status: 200,
					headers: { "Content-Type": "text/html" },
				});
			}

			if (url.pathname === "/default-sqli") {
				const id = url.searchParams.get("id") ?? "1";
				if (id.includes("'") || id.includes("\"")) {
					return new Response("Database error: SQL syntax error near quote", { status: 500 });
				}
				return new Response(JSON.stringify({ id: 1 }), {
					status: 200,
					headers: { "Content-Type": "application/json" },
				});
			}

			if (url.pathname === "/default-file") {
				const file = url.searchParams.get("file") ?? "readme.txt";
				if (file.includes("..")) {
					return new Response("Error: ENOENT no such file or directory", { status: 400 });
				}
				return new Response("readme content", { status: 200 });
			}

			if (url.pathname === "/default-render") {
				const name = url.searchParams.get("name") ?? "alice";
				if (name === "dfx{{7*7}}") {
					return new Response("Rendered: dfx49", { status: 200 });
				}
				return new Response("Rendered: guest", { status: 200 });
			}

			if (url.pathname === "/default-safe") {
				return new Response(JSON.stringify({ status: "ok" }), {
					status: 200,
					headers: { "Content-Type": "application/json" },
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



describe("runHeuristicVerification", () => {
	it("runs end-to-end recon -> graph -> heuristic differential verification without AI", async () => {
		const nmapXml = `<?xml version="1.0"?><nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="${server.port}"><state state="open"/><service name="http" product="Bun"/></port></ports></host></nmaprun>`;
		const katanaJsonl = JSON.stringify({
			request: { method: "GET", endpoint: `${baseUrl}/search?q=hello` },
			response: { status_code: 200, headers: { "content-type": "text/html" } },
		});

		const graph = buildAttackSurfaceGraph({
			target: baseUrl,
			services: parseNmapXml(nmapXml, "127.0.0.1"),
			endpoints: parseKatanaJsonl(katanaJsonl),
		});

		const result = await runHeuristicVerification(graph, {
			scope,
			concurrency: 2,
			tokenFactory: (idx) => `difflux"'<>test_${idx}`,
		});

		expect(result.warnings).toHaveLength(2);
		expect(result.warnings.every((warning) => warning.includes("parameter request cap (5)"))).toBe(true);
		const reflectionFinding = result.findings.find((f) => f.parameter === "q");
		expect(reflectionFinding?.status).toBe("Confirmed");
		expect(reflectionFinding?.reproduction).toEqual({ ...reflectionFinding!.evidence!.probeRequest, curlCommand: reflectionFinding!.evidence!.curlCommand });
		expect(reflectionFinding?.evidence?.diff.reflectionMatched).toBe(true);
		expect(reflectionFinding?.evidence?.diff.unencodedReflection).toBe(true);
	});

	it("runs default probes up to the policy cap and filters FalsePositives", async () => {
		const graph = buildAttackSurfaceGraph({
			target: baseUrl,
			endpoints: [
				{
					id: `GET:${baseUrl}/default-sqli`,
					url: `${baseUrl}/default-sqli?id=1`,
					method: "GET",
					path: "/default-sqli",
					queryParams: ["id"],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 90,
					tags: [],
					source: "manual",
				},
				{
					id: `GET:${baseUrl}/default-file`,
					url: `${baseUrl}/default-file?file=readme.txt`,
					method: "GET",
					path: "/default-file",
					queryParams: ["file"],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 85,
					tags: [],
					source: "manual",
				},
				{
					id: `GET:${baseUrl}/default-render`,
					url: `${baseUrl}/default-render?name=alice`,
					method: "GET",
					path: "/default-render",
					queryParams: ["name"],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 80,
					tags: [],
					source: "manual",
				},
			],
		});

		const result = await runHeuristicVerification(graph, { scope, concurrency: 3 });
		expect(result.findings.some((f) => f.category === "sqli" && f.status === "Confirmed")).toBe(true);
		expect(result.findings.some((f) => f.category === "path-traversal" && f.status === "Confirmed")).toBe(true);
		expect(result.findings.some((f) => f.category === "ssti")).toBe(false);
		expect(result.warnings.some((warning) => warning.includes("parameter request cap (5)"))).toBe(true);

		const safeGraph = buildAttackSurfaceGraph({
			target: baseUrl,
			endpoints: [
				{
					id: `GET:${baseUrl}/default-safe`,
					url: `${baseUrl}/default-safe?q=normal`,
					method: "GET",
					path: "/default-safe",
					queryParams: ["q"],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 40,
					tags: [],
					source: "manual",
				},
			],
		});
		const safeRes = await runHeuristicVerification(safeGraph, { scope, concurrency: 2 });
		expect(safeRes.findings).toEqual([]);

		const escapedGraph = buildAttackSurfaceGraph({
			target: baseUrl,
			endpoints: [
				{
					id: `GET:${baseUrl}/search-escaped`,
					url: `${baseUrl}/search-escaped?q=hello`,
					method: "GET",
					path: "/search-escaped",
					queryParams: ["q"],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 60,
					tags: [],
					source: "katana",
				},
			],
		});
		const escapedRes = await runHeuristicVerification(escapedGraph, { scope, concurrency: 2, customTemplates: [] });
		expect(escapedRes.findings).toHaveLength(1);
		expect(escapedRes.findings[0]?.status).toBe("Suspected");
		expect(escapedRes.findings[0]?.evidence?.diff.unencodedReflection).toBe(false);
	});

	it("records warnings instead of throwing when a probe request fails", async () => {
		const graph = buildAttackSurfaceGraph({
			target: baseUrl,
			endpoints: [
				{
					id: `GET:${baseUrl}/fail`,
					url: `${baseUrl}/fail?x=1`,
					method: "GET",
					path: "/fail",
					queryParams: ["x"],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 50,
					tags: [],
					source: "manual",
				},
			],
		});

		const res = await runHeuristicVerification(graph, {
			scope,
			customTemplates: [],
			fetchFn: () => Promise.reject(new Error("connection reset")),
		});
		expect(res.findings).toEqual([]);
		expect(res.warnings[0]).toContain("connection reset");
	});

	it("replays cached probe results per probe without sending requests", async () => {
		const dir = await mkdtemp(join(tmpdir(), "difflux-probe-cache-"));
		const cache = createItemCache({ dir, ttlMs: 60_000, toolVersion: "test" });
		const graph = buildAttackSurfaceGraph({ target: baseUrl, endpoints: parseKatanaJsonl(JSON.stringify({ request: { method: "GET", endpoint: `${baseUrl}/search?q=hello` } })) });
		const customTemplates = [{ label: "reflect", category: "xss" as const, severity: "medium" as const, value: "dfx<b>" }];
		let requests = 0;
		const fetchFn = (input: string | URL | Request, init?: RequestInit) => {
			requests++;
			return fetch(input, init);
		};
		try {
			const first = await runHeuristicVerification(graph, { scope: { ...scope }, customTemplates, fetchFn, cache });
			expect(first.probesCached).toBe(0);
			expect(requests).toBeGreaterThan(0);
			requests = 0;
			const replay = await runHeuristicVerification(graph, { scope: { ...scope }, customTemplates, fetchFn, cache });
			expect(requests).toBe(0);
			expect(replay.probesCached).toBe(replay.probesExecuted);
			expect(replay.findings.map((f) => f.status)).toEqual(first.findings.map((f) => f.status));
		} finally {
			await rm(dir, { recursive: true, force: true });
		}
	});
});
