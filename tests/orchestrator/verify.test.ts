import {
	afterAll,
	beforeAll,
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildHeadersWithCookies,
	buildSeedEndpoint,
	runVerifyPipeline,
} from "@/orchestrator/index.ts";
import {
	type ScanConfig,
} from "@/types/index.ts";



let server: ReturnType<typeof Bun.serve>;
let baseUrl: string;
let baseConfig: ScanConfig;



beforeAll(() => {
	server = Bun.serve({
		hostname: "127.0.0.1",
		port: 0,
		fetch(req) {
			const url = new URL(req.url);
			if (url.pathname === "/search") {
				const q = url.searchParams.get("q") ?? "";
				return new Response(`<html><body><p>Query: ${q}</p></body></html>`, {
					status: 200,
					headers: { "Content-Type": "text/html" },
				});
			}
			return new Response("OK", { status: 200 });
		},
	});

	baseUrl = `http://127.0.0.1:${server.port}`;
	baseConfig = {
		target: baseUrl,
		scope: {
			rawTarget: baseUrl,
			allowedHosts: ["127.0.0.1"],
			allowedCidrs: ["127.0.0.1/32"],
			allowedPorts: [server.port!],
			allowSubdomains: false,
		},
		noAi: true,
		outputDir: "./out",
		cookies: [],
		headers: {},
		concurrency: 2,
		timeoutMs: 5000,
	};
});

afterAll(async () => {
	await server.stop(true);
});



describe("verify pipeline and helpers", () => {
	it("builds merged Cookie headers and seed endpoints directly", () => {
		const merged = buildHeadersWithCookies({
			...baseConfig,
			headers: { "X-Env": "test" },
			cookies: ["a=1", "b=2"],
		});
		expect(merged).toEqual({ "X-Env": "test", "Cookie": "a=1; b=2" });

		const preserved = buildHeadersWithCookies({
			...baseConfig,
			headers: { cookie: "explicit=1" },
			cookies: ["ignored=2"],
		});
		expect(preserved).toEqual({ cookie: "explicit=1" });

		const seed = buildSeedEndpoint("http://127.0.0.1:8080/items?id=1&id=2&sort=asc");
		expect(seed.path).toBe("/items");
		expect(seed.queryParams).toEqual(["id", "sort"]);
		expect(seed.source).toBe("manual");
	});

	it("supports verify pipeline both with a template path and direct heuristic probing", async () => {
		let capturedCmd: string[] = [];
		const started: string[] = [];
		const stages: string[] = [];
		const tplRes = await runVerifyPipeline(baseConfig, "./poc.yaml", {
			runCmd: (cmd) => {
				capturedCmd = cmd;
				return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
			},
			onStageStart: (stage) => started.push(stage),
			onStageComplete: (stage) => stages.push(stage),
		});
		expect(capturedCmd).toContain("-t");
		expect(capturedCmd).toContain("./poc.yaml");
		expect(tplRes.findings).toEqual([]);
		expect(tplRes.graph.endpoints).toHaveLength(1);

		const directRes = await runVerifyPipeline({
			...baseConfig,
			target: `${baseUrl}/search?q=test`,
			cookies: ["sid=abc"],
			headers: { "X-Test": "1" },
		}, undefined, {
			onStageStart: (stage) => started.push(stage),
			onStageComplete: (stage) => stages.push(stage),
		});
		expect(directRes.findings.some((f) => f.status === "Confirmed")).toBe(true);
		expect(directRes.graph.target).toContain("/search?q=test");
		expect(started).toEqual(["Verify", "Verify"]);
		expect(stages).toEqual(["Verify", "Verify"]);
	});
});
