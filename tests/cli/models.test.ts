import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildModelsEndpoint,
	fetchLlmModels,
	formatLlmModelsSection,
	formatModelsOutput,
} from "@/cli/index.ts";



describe("LLM models fetcher and formatter", () => {
	it("normalizes base URLs into OpenAI-compatible /models endpoints", () => {
		expect(buildModelsEndpoint("http://localhost:11434")).toBe("http://localhost:11434/v1/models");
		expect(buildModelsEndpoint("http://localhost:11434/")).toBe("http://localhost:11434/v1/models");
		expect(buildModelsEndpoint("http://llm.local/v1/")).toBe("http://llm.local/v1/models");
		expect(buildModelsEndpoint("https://generativelanguage.googleapis.com/v1beta/openai"))
			.toBe("https://generativelanguage.googleapis.com/v1beta/openai/models");
	});

	it("returns unconfigured result when LLM_BASE_URL is absent", async () => {
		const res = await fetchLlmModels(2000, { env: {} });
		expect(res.configured).toBe(false);
		expect(res.reachable).toBe(false);
		expect(Bun.stripANSI(formatModelsOutput(res))).toContain("[INFO]");
	});

	it("fetches available models, deduplicates IDs, and highlights the selected model", async () => {
		let capturedAuth: string | undefined;
		const res = await fetchLlmModels(2000, {
			fetchFn: (url, init) => {
				expect(url).toBe("http://localhost:11434/v1/models");
				capturedAuth = (init?.headers as Record<string, string> | undefined)?.Authorization;
				return Promise.resolve(new Response(JSON.stringify({
					data: [
						{ id: "qwen2.5:14b" },
						{ id: "llama3.1:latest" },
						{ id: "llama3.1:latest" },
						{ id: "   " },
						{ notId: true },
					],
				}), { status: 200 }));
			},
			env: {
				LLM_BASE_URL: "http://localhost:11434",
				LLM_API_KEY: "secret",
				LLM_MODEL: "llama3.1:latest",
			},
		});

		expect(capturedAuth).toBe("Bearer secret");
		expect(res.reachable).toBe(true);
		expect(res.availableModels).toEqual(["qwen2.5:14b", "llama3.1:latest"]);

		const output = Bun.stripANSI(formatModelsOutput(res));
		expect(output).toContain("Models:");
		expect(output).toContain("- qwen2.5:14b");
		expect(output).toContain("* llama3.1:latest (selected)");
		expect(output).not.toContain("not found in server model list");
	});

	it("warns on configured model mismatch and tolerates empty or malformed responses", async () => {
		const mismatch = await fetchLlmModels(2000, {
			fetchFn: () => Promise.resolve(new Response(JSON.stringify({
				data: [{ id: "qwen2.5:14b" }],
			}), { status: 200 })),
			env: {
				LLM_BASE_URL: "http://localhost:11434",
				LLM_MODEL: "missing-model",
			},
		});
		expect(Bun.stripANSI(formatLlmModelsSection(mismatch).join("\n"))).toContain(
			"[WARN] Configured model \"missing-model\" not found in server model list",
		);

		const emptyList = await fetchLlmModels(2000, {
			fetchFn: () => Promise.resolve(new Response(JSON.stringify({ data: [] }), { status: 200 })),
			env: { LLM_BASE_URL: "http://localhost:11434" },
		});
		expect(emptyList.availableModels).toEqual([]);
		expect(Bun.stripANSI(formatModelsOutput(emptyList))).toContain("No models returned");

		const malformedJson = await fetchLlmModels(2000, {
			fetchFn: () => Promise.resolve(new Response("not-json", { status: 200 })),
			env: { LLM_BASE_URL: "http://localhost:11434" },
		});
		expect(malformedJson.availableModels).toEqual([]);

		const nonArrayData = await fetchLlmModels(2000, {
			fetchFn: () => Promise.resolve(new Response(JSON.stringify({ data: "unexpected" }), { status: 200 })),
			env: { LLM_BASE_URL: "http://localhost:11434" },
		});
		expect(nonArrayData.availableModels).toEqual([]);

		const noDataKey = await fetchLlmModels(2000, {
			fetchFn: () => Promise.resolve(new Response(JSON.stringify({}), { status: 200 })),
			env: { LLM_BASE_URL: "http://localhost:11434" },
		});
		expect(noDataKey.availableModels).toEqual([]);
	});

	it("handles non-200 HTTP responses and network failures cleanly", async () => {
		const non200 = await fetchLlmModels(2000, {
			fetchFn: () => Promise.resolve(new Response("unauthorized", { status: 401 })),
			env: { LLM_BASE_URL: "http://llm.local/v1/" },
		});
		expect(non200.reachable).toBe(false);
		expect(non200.statusCode).toBe(401);
		expect(Bun.stripANSI(formatModelsOutput(non200))).toContain("[WARN]");

		const netErr = await fetchLlmModels(2000, {
			fetchFn: () => Promise.reject(new Error("ECONNREFUSED")),
			env: { LLM_BASE_URL: "http://llm.local" },
		});
		expect(netErr.reachable).toBe(false);
		expect(netErr.message).toContain("ECONNREFUSED");
	});
});
