import {
	afterAll,
	beforeAll,
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildPlannerMessages,
	executeHypothesisChain,
	extractRuleValue,
	runAiPlanner,
	substituteTemplateVars,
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



describe("AI exploit chaining planner", () => {
	it("substitutes template variables and builds compact planner prompts", () => {
		expect(substituteTemplateVars("Bearer {{token}} / {{missing}}", { token: "abc" })).toBe("Bearer abc / {{missing}}");

		const graph = buildAttackSurfaceGraph({ target: baseUrl });
		const messages = buildPlannerMessages(graph);
		expect(messages).toHaveLength(2);
		expect(messages[0]?.role).toBe("system");
		expect(messages[1]?.content).toContain(baseUrl);
	});

	it("executes a 2-step token/cookie chain, confirms via diff verifier, and updates graph authContexts", async () => {
		const graph = buildAttackSurfaceGraph({
			target: baseUrl,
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
		expect(result.hypothesesProposed).toBe(1);
		expect(result.usage.totalTokens).toBe(240);
		expect(result.findings).toHaveLength(1);
		expect(result.findings[0]?.status).toBe("Confirmed");
		expect(result.findings[0]?.source).toBe("ai-chain");
		expect(result.findings[0]?.evidence?.diff.statusDelta).toBe(-203);
		expect(result.findings[0]?.evidence?.diff.matchedIndicators).toEqual(["ADMIN_GRANTED"]);

		expect(result.updatedGraph.authContexts).toHaveLength(1);
		expect(result.updatedGraph.authContexts[0]?.headers.Authorization).toBe("Bearer tok_999");
		expect(result.updatedGraph.authContexts[0]?.cookies.sid).toBe("cookie_abc");
	});

	it("isolates out-of-scope hypotheses with warnings and supports unconfigured LLM fallback", async () => {
		const graph = buildAttackSurfaceGraph({ target: baseUrl });

		const fallbackRes = await runAiPlanner(graph, { scope, llm: undefined });
		expect(fallbackRes.fallbackUsed).toBe(true);
		expect(fallbackRes.findings).toEqual([]);

		let caught: unknown;
		try {
			await executeHypothesisChain(
				{
					title: "Out of Scope Attempt",
					category: "ssrf",
					severity: "high",
					targetEndpoint: "https://evil.example.com/secret",
					rationale: "Should be blocked by scope lock.",
					steps: [{ name: "bad-step", method: "GET", url: "https://evil.example.com/secret" }],
					expectedIndicators: [],
				},
				{ scope },
			);
		} catch (error) {
			caught = error;
		}
		expect(caught).toBeInstanceOf(Error);
	});

	it("parses multiple Set-Cookie headers with Expires commas and special-char cookie names safely", () => {
		const mockResponse = {
			body: "",
			snapshot: {
				status: 200,
				bodyLength: 0,
				latencyMs: 5,
				structureHash: "h",
				headers: {
					"set-cookie": [
						"theme=dark; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/",
						"app.sid+1=tok_special_42; Expires=Thu, 22 Oct 2026 07:28:00 GMT; HttpOnly",
					].join(", "),
				},
			},
		};

		const exact = extractRuleValue({ name: "app.sid+1", from: "cookie", pattern: "app.sid+1" }, mockResponse);
		expect(exact).toBe("tok_special_42");

		const nonMatch = extractRuleValue({ name: "appXsid1", from: "cookie", pattern: "appXsid1" }, mockResponse);
		expect(nonMatch).toBeUndefined();
	});

	it("propagates extracted auth token and cookie automatically when subsequent step omits explicit headers", async () => {
		const chainRes = await executeHypothesisChain(
			{
				title: "Auto-Propagated Auth Chain",
				category: "auth",
				severity: "high",
				targetEndpoint: `${baseUrl}/api/admin`,
				rationale: "Extracted token and cookie should propagate to follow-up request automatically.",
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
						name: "access-admin-implicit",
						method: "GET",
						url: `${baseUrl}/api/admin`,
					},
				],
				expectedIndicators: ["ADMIN_GRANTED"],
			},
			{ scope },
		);

		expect(chainRes.status).toBe("Confirmed");
		expect(chainRes.finding?.evidence?.diff.matchedIndicators).toEqual(["ADMIN_GRANTED"]);
	});
});
