import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildChatCompletionsUrl,
	requestChatCompletion,
	requestValidatedPlan,
} from "@/ai/index.ts";
import {
	type LLMConfig,
} from "@/types/index.ts";



const TEST_CONFIG: LLMConfig = {
	baseUrl: "http://localhost:11434",
	apiKey: "test-key",
	model: "llama3",
};

const VALID_PLAN_JSON = JSON.stringify({
	hypotheses: [
		{
			title: "Canary Parameter Reflection Check",
			category: "xss",
			severity: "medium",
			targetEndpoint: "http://app.local/search",
			parameter: "q",
			rationale: "Check whether query parameter reflects in HTML response.",
			steps: [
				{
					name: "probe-canary",
					method: "GET",
					url: "http://app.local/search?q=difflux_probe_1",
				},
			],
			expectedIndicators: ["difflux_probe_1"],
		},
	],
});



describe("OpenAI-compatible LLM client", () => {
	it("normalizes base URLs into /v1/chat/completions", () => {
		expect(buildChatCompletionsUrl("http://localhost:11434")).toBe("http://localhost:11434/v1/chat/completions");
		expect(buildChatCompletionsUrl("http://localhost:11434/v1/")).toBe("http://localhost:11434/v1/chat/completions");
		expect(buildChatCompletionsUrl("https://api.example.com/v1/chat/completions")).toBe(
			"https://api.example.com/v1/chat/completions",
		);
	});

	it("retries transient 500 responses and returns validated plan with token usage", async () => {
		let attempts = 0;
		const logged: string[] = [];
		const result = await requestValidatedPlan(
			TEST_CONFIG,
			[{ role: "user", content: "plan" }],
			{
				maxRetries: 2,
				retryDelayMs: 5,
				log: (message) => logged.push(message),
				fetchFn: (url, init) => {
					attempts++;
					expect(url).toBe("http://localhost:11434/v1/chat/completions");
					expect((init?.headers as Record<string, string>).Authorization).toBe("Bearer test-key");

					if (attempts === 1) {
						return Promise.resolve(new Response("temporary overload", { status: 503 }));
					}
					return Promise.resolve(
						new Response(
							JSON.stringify({
								choices: [{ message: { content: `\`\`\`json\n${VALID_PLAN_JSON}\n\`\`\`` } }],
								usage: { prompt_tokens: 120, completion_tokens: 45, total_tokens: 165 },
							}),
							{ status: 200, headers: { "Content-Type": "application/json" } },
						),
					);
				},
			},
		);

		expect(attempts).toBe(2);
		expect(result.ok).toBe(true);
		expect(result.fallbackUsed).toBe(false);
		expect(result.plan.hypotheses).toHaveLength(1);
		expect(result.usage.totalTokens).toBe(165);
		expect(logged[0]).toStartWith("LLM request (1/2) -> POST http://localhost:11434/v1/chat/completions (model=");
		expect(logged[1]).toBe("LLM request (1/2) failed: LLM HTTP 503: temporary overload (retrying)");
		expect(logged[2]).toStartWith("LLM request (2/2) -> POST ");
		expect(logged[3]).toMatch(/^LLM request \(2\/2\) <- HTTP 200 \(model=.+, inputTokens=120, outputTokens=45, rate=[\d.]+ tokens\/s\)$/);
		expect(logged[4]).toBe("LLM plan parsed: hypotheses=1");
	});

	it("does not retry non-transient 401 errors", async () => {
		let attempts = 0;
		let caught: unknown;
		try {
			await requestChatCompletion(TEST_CONFIG, [{ role: "user", content: "hi" }], {
				maxRetries: 2,
				retryDelayMs: 5,
				fetchFn: () => {
					attempts++;
					return Promise.resolve(new Response("unauthorized", { status: 401 }));
				},
			});
		} catch (error) {
			caught = error;
		}

		expect(attempts).toBe(1);
		expect(caught).toBeInstanceOf(Error);
	});

	it("falls back gracefully when LLM is unconfigured, unreachable, or returns invalid schema", async () => {
		const unconfigured = await requestValidatedPlan(undefined, [{ role: "user", content: "hi" }]);
		expect(unconfigured.ok).toBe(false);
		expect(unconfigured.fallbackUsed).toBe(true);
		expect(unconfigured.plan.hypotheses).toEqual([]);

		const unreachable = await requestValidatedPlan(TEST_CONFIG, [{ role: "user", content: "hi" }], {
			maxRetries: 0,
			fetchFn: () => Promise.reject(new Error("ECONNREFUSED")),
		});
		expect(unreachable.ok).toBe(false);
		expect(unreachable.fallbackUsed).toBe(true);
		expect(unreachable.reason).toContain("ECONNREFUSED");

		const invalidSchema = await requestValidatedPlan(TEST_CONFIG, [{ role: "user", content: "hi" }], {
			maxRetries: 0,
			fetchFn: () => Promise.resolve(
				new Response(
					JSON.stringify({
						choices: [{ message: { content: JSON.stringify({ wrong: true }) } }],
						usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 },
					}),
					{ status: 200 },
				),
			),
		});
		expect(invalidSchema.ok).toBe(false);
		expect(invalidSchema.fallbackUsed).toBe(true);
		expect(invalidSchema.reason).toContain("Schema validation failed");
		expect(invalidSchema.usage.totalTokens).toBe(15);

		// Invalid OpenAI envelope and transient network-error retry
		let netAttempts = 0;
		const recovered = await requestChatCompletion(TEST_CONFIG, [{ role: "user", content: "hi" }], {
			maxRetries: 1,
			retryDelayMs: 5,
			fetchFn: () => {
				netAttempts++;
				if (netAttempts === 1) {
					return Promise.reject(new Error("ECONNRESET"));
				}
				return Promise.resolve(
					new Response(JSON.stringify({ choices: [{ message: { content: "{\"hypotheses\":[]}" } }] }), { status: 200 }),
				);
			},
		});
		expect(netAttempts).toBe(2);
		expect(recovered.content).toBe("{\"hypotheses\":[]}");

		const badEnvelope = await requestValidatedPlan(TEST_CONFIG, [{ role: "user", content: "hi" }], {
			maxRetries: 0,
			fetchFn: () => Promise.resolve(new Response(JSON.stringify({}), { status: 200 })),
		});
		expect(badEnvelope.fallbackUsed).toBe(true);
		expect(badEnvelope.reason).toContain("Invalid OpenAI chat completion response envelope");
	});
});
