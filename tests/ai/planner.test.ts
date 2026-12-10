import {
	afterAll,
	beforeAll,
	describe,
	expect,
	it,
} from "bun:test";

import {
	runAiPlanner,
} from "@/ai/index.ts";
import {
	buildAttackSurfaceGraph,
} from "@/graph/index.ts";
import {
	type LLMConfig,
	type TargetScope,
} from "@/types/index.ts";



let server: ReturnType<typeof Bun.serve>;
let baseUrl: string;
let scope: TargetScope;

const MOCK_LLM_CONFIG: LLMConfig = {
	baseUrl: "http://mock-llm.local",
	apiKey: "mock-key",
	model: "mock-model",
};



beforeAll(() => {
	server = Bun.serve({
		hostname: "127.0.0.1",
		port: 0,
		fetch(req) {
			const url = new URL(req.url);

			if (url.pathname === "/auth/token" && req.method === "POST") {
				return new Response(JSON.stringify({ token: "tok_999" }), {
					status: 200,
					headers: {
						"Content-Type": "application/json",
						"Set-Cookie": "sid=cookie_abc; Path=/; HttpOnly",
					},
				});
			}

			if (url.pathname === "/api/admin") {
				const auth = req.headers.get("authorization");
				const cookie = req.headers.get("cookie") ?? "";
				if (auth === "Bearer tok_999" && cookie.includes("sid=cookie_abc")) {
					return new Response(JSON.stringify({ panel: "ADMIN_GRANTED", users: 42 }), {
						status: 200,
						headers: { "Content-Type": "application/json" },
					});
				}
				return new Response(JSON.stringify({ error: "forbidden" }), {
					status: 403,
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



describe("runAiPlanner", () => {
	it("executes LLM hypotheses, merges/adds AuthContexts, and isolates out-of-scope hypotheses", async () => {
		const graph = buildAttackSurfaceGraph({
			target: baseUrl,
			authContexts: [
				{
					name: "chain:token-to-admin-chain",
					headers: { "X-Initial": "1" },
					cookies: { existing: "yes" },
				},
			],
			endpoints: [
				{
					id: `POST:${baseUrl}/auth/token`,
					url: `${baseUrl}/auth/token`,
					method: "POST",
					path: "/auth/token",
					queryParams: [],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 70,
					tags: [],
					source: "katana",
				},
				{
					id: `GET:${baseUrl}/api/admin`,
					url: `${baseUrl}/api/admin`,
					method: "GET",
					path: "/api/admin",
					queryParams: [],
					formFields: [],
					headers: {},
					statusCode: 403,
					authRequired: true,
					attackSurfaceScore: 95,
					tags: [],
					source: "katana",
				},
			],
		});

		const llmResponse = {
			choices: [
				{
					message: {
						content: JSON.stringify({
							hypotheses: [
								{
									title: "Token-to-Admin Chain",
									category: "auth",
									severity: "high",
									targetEndpoint: `${baseUrl}/api/admin`,
									rationale: "Unauthenticated token endpoint grants access to admin API.",
									steps: [
										{
											name: "fetch-token",
											method: "POST",
											url: `${baseUrl}/auth/token`,
											extract: [
												{ name: "authToken", from: "body", pattern: "\"token\":\"([^\"]+)\"" },
												{ name: "sid", from: "cookie", pattern: "sid" },
											],
										},
										{
											name: "access-admin",
											method: "GET",
											url: `${baseUrl}/api/admin`,
											headers: {
												Authorization: "Bearer {{authToken}}",
												Cookie: "sid={{sid}}",
											},
										},
									],
									expectedIndicators: ["ADMIN_GRANTED"],
								},
								{
									title: "New Auth Context Chain",
									category: "auth",
									severity: "medium",
									targetEndpoint: `${baseUrl}/api/admin`,
									rationale: "Creates a distinct AuthContext entry.",
									steps: [
										{
											name: "fetch-token-2",
											method: "POST",
											url: `${baseUrl}/auth/token`,
											extract: [{ name: "sid", from: "cookie", pattern: "sid" }],
										},
										{
											name: "call-admin-2",
											method: "GET",
											url: `${baseUrl}/api/admin`,
										},
									],
									expectedIndicators: [],
								},
								{
									title: "Blocked Out-Of-Scope Chain",
									category: "ssrf",
									severity: "high",
									targetEndpoint: "https://evil.example.com/secret",
									rationale: "Must be caught and recorded as warning by runAiPlanner.",
									steps: [{ name: "bad", method: "GET", url: "https://evil.example.com/secret" }],
									expectedIndicators: [],
								},
							],
						}),
					},
				},
			],
			usage: { prompt_tokens: 150, completion_tokens: 90, total_tokens: 240 },
		};

		const result = await runAiPlanner(graph, {
			scope,
			llm: MOCK_LLM_CONFIG,
			llmFetchFn: () => Promise.resolve(new Response(JSON.stringify(llmResponse), { status: 200 })),
		});

		expect(result.fallbackUsed).toBe(false);
		expect(result.hypothesesProposed).toBe(3);
		expect(result.probesExecuted).toBe(2);
		expect(result.usage.totalTokens).toBe(240);
		expect(result.findings).toHaveLength(1);
		expect(result.findings[0]?.status).toBe("Confirmed");
		expect(result.findings[0]?.source).toBe("ai-chain");
		expect(result.warnings.some((w) => w.includes("Blocked Out-Of-Scope Chain"))).toBe(true);

		expect(result.updatedGraph.authContexts).toHaveLength(2);
		expect(result.updatedGraph.authContexts[0]?.headers.Authorization).toBe("Bearer tok_999");
		expect(result.updatedGraph.authContexts[0]?.cookies.sid).toBe("cookie_abc");
	});

	it("falls back cleanly when LLM is unconfigured", async () => {
		const graph = buildAttackSurfaceGraph({ target: baseUrl });
		const fallbackRes = await runAiPlanner(graph, { scope, llm: undefined });
		expect(fallbackRes.fallbackUsed).toBe(true);
		expect(fallbackRes.findings).toEqual([]);
	});
});
