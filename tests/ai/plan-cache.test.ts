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
	executeCachedHypothesis,
	requestCachedPlan,
} from "@/ai/index.ts";
import {
	type ExploitHypothesis,
	type LLMConfig,
	type TargetScope,
} from "@/types/index.ts";
import {
	createItemCache,
	type ItemCache,
} from "@/utils/index.ts";



const LLM: LLMConfig = { baseUrl: "http://mock-llm.local", apiKey: "k", model: "m" };
const MESSAGES = [{ role: "user" as const, content: "plan" }];

let server: ReturnType<typeof Bun.serve>;
let baseUrl = "";
let scope: TargetScope;
let dir = "";
let cache: ItemCache;



function hypothesis(): ExploitHypothesis {
	return {
		title: "Reflect",
		category: "xss",
		severity: "medium",
		targetEndpoint: `${baseUrl}/echo`,
		rationale: "r",
		steps: [{ name: "probe", method: "GET", url: `${baseUrl}/echo?q=dfx` }],
		expectedIndicators: ["dfx"],
	};
}

function llmFetch(calls: { count: number }, status = 200): typeof fetch {
	const plan = { hypotheses: [{ title: "h", category: "xss", severity: "low", targetEndpoint: "http://x/", rationale: "r", steps: [{ name: "s", method: "GET", url: "http://x/" }], expectedIndicators: [] }] };
	return (() => {
		calls.count++;
		return Promise.resolve(new Response(JSON.stringify({ choices: [{ message: { content: JSON.stringify(plan) } }], usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 } }), { status }));
	}) as unknown as typeof fetch;
}

beforeAll(async () => {
	server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response("dfx reflected", { status: 200 }) });
	baseUrl = `http://127.0.0.1:${server.port}`;
	scope = { rawTarget: baseUrl, allowedHosts: ["127.0.0.1"], allowedCidrs: [], allowedPorts: [server.port!], allowSubdomains: false };
	dir = await mkdtemp(join(tmpdir(), "difflux-plan-cache-"));
	cache = createItemCache({ dir, ttlMs: 60_000, toolVersion: "test" })!;
});

afterAll(async () => {
	await server.stop(true);
	await rm(dir, { recursive: true, force: true });
});



describe("AI planner item cache", () => {
	it("replays successful LLM plans without tokens and never caches fallbacks", async () => {
		const calls = { count: 0 };
		const logs: string[] = [];
		const ctx = { cache, target: "127.0.0.1", log: (m: string) => logs.push(m) };
		const first = await requestCachedPlan(LLM, MESSAGES, { fetchFn: llmFetch(calls), maxRetries: 0 }, ctx);
		expect(first.usage.totalTokens).toBe(15);
		const second = await requestCachedPlan(LLM, MESSAGES, { fetchFn: llmFetch(calls), maxRetries: 0 }, ctx);
		expect(calls.count).toBe(1);
		expect(second).toEqual({ ok: true, fallbackUsed: false, plan: first.plan, usage: { promptTokens: 0, completionTokens: 0, totalTokens: 0 } });
		expect(logs).toContain("LLM plan cache hit: hypotheses=1, savedTokens=15");

		const other = [{ role: "user" as const, content: "other" }];
		expect((await requestCachedPlan(LLM, other, { fetchFn: llmFetch(calls, 500), maxRetries: 0 }, ctx)).ok).toBe(false);
		expect((await requestCachedPlan(LLM, other, { fetchFn: llmFetch(calls), maxRetries: 0 }, ctx)).usage.totalTokens).toBe(15);
		expect((await requestCachedPlan(undefined, MESSAGES, {}, ctx)).fallbackUsed).toBe(true);
		expect((await requestCachedPlan(LLM, MESSAGES, { fetchFn: llmFetch(calls), maxRetries: 0 }, { target: "127.0.0.1" })).usage.totalTokens).toBe(15);
	});

	it("replays hypothesis chain results per hypothesis and request context", async () => {
		const logs: string[] = [];
		const ctx = { cache, target: "127.0.0.1", log: (m: string) => logs.push(m) };
		const first = await executeCachedHypothesis(hypothesis(), { scope, nonHttpPorts: new Set([22, 21]) }, ctx);
		expect(first.cached).toBe(false);
		await server.stop(true);
		const replay = await executeCachedHypothesis(hypothesis(), { scope, nonHttpPorts: new Set([22, 21]) }, ctx);
		expect(replay.cached).toBe(true);
		expect(replay.status).toBe(first.status);
		expect(logs).toContain(`AI chain cache hit for "Reflect": status=${first.status}`);
		const uncached = await executeCachedHypothesis(hypothesis(), { scope, headers: { "X-A": "1" } }, { target: "127.0.0.1" }).catch((error: unknown) => error);
		expect(uncached).toBeInstanceOf(Error);
	});
});
