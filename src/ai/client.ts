import {
	z,
} from "zod";

import {
	type LLMConfig,
	type LLMPlanResponse,
} from "@/types/index.ts";
import {
	buildOpenAiEndpoint,
	getErrorMessage,
	parseLLMPlanResponse,
} from "@/utils/index.ts";
import {
	type FetchLike,
} from "@/verifier/index.ts";



const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_RETRIES = 2;
const DEFAULT_RETRY_DELAY_MS = 300;
const DEFAULT_TEMPERATURE = 0.2;

const ChatCompletionEnvelopeSchema = z.object({
	choices: z.array(
		z.object({
			message: z.object({
				content: z.string(),
			}),
		}),
	).min(1),
	usage: z.object({
		prompt_tokens: z.number().optional(),
		completion_tokens: z.number().optional(),
		total_tokens: z.number().optional(),
	}).optional(),
});



/** OpenAI-compatible chat message payload. */
export interface ChatMessage {
	role: "system" | "user" | "assistant";
	content: string;
}

/** Token usage counters reported by an OpenAI-compatible chat completion response. */
export interface LLMTokenUsage {
	promptTokens: number;
	completionTokens: number;
	totalTokens: number;
}

/** Options controlling LLM HTTP timeouts, retries, temperature, and test mocking. */
export interface LLMClientOptions {
	/** Per-attempt timeout in milliseconds (default: `30000`). */
	timeoutMs?: number;
	/** Maximum retry attempts for transient network/429/5xx failures (default: `2`). */
	maxRetries?: number;
	/** Base delay in milliseconds between retries (default: `300`). */
	retryDelayMs?: number;
	/** Sampling temperature sent to `/v1/chat/completions` (default: `0.2`). */
	temperature?: number;
	/** Optional `fetch` override for deterministic unit tests. */
	fetchFn?: FetchLike;
	/** Optional per-request progress logger; `durationMs` is the elapsed time of the logged request. */
	log?: (message: string, durationMs?: number) => void;
}

/** Raw text and token usage returned by `requestChatCompletion`. */
export interface ChatCompletionResult {
	content: string;
	usage: LLMTokenUsage;
}

/** Result of requesting a validated `LLMPlanResponse`, with graceful fallback metadata on failure. */
export interface LLMPlanResult {
	ok: boolean;
	fallbackUsed: boolean;
	plan: LLMPlanResponse;
	usage: LLMTokenUsage;
	reason?: string;
}



const ZERO_USAGE: LLMTokenUsage = {
	promptTokens: 0,
	completionTokens: 0,
	totalTokens: 0,
};

/** Normalizes a base URL into an OpenAI-compatible `/chat/completions` endpoint URL. */
export function buildChatCompletionsUrl(baseUrl: string): string {
	return buildOpenAiEndpoint(baseUrl, "chat/completions");
}

function isRetryableStatus(status: number): boolean {
	return status === 429 || status >= 500;
}

/**
 * Calls an OpenAI-compatible `/v1/chat/completions` endpoint with timeout and transient-error retries.
 * @throws {Error} When all attempts fail or the response envelope is malformed.
 */
export async function requestChatCompletion(
	config: LLMConfig,
	messages: ChatMessage[],
	options: LLMClientOptions = {},
): Promise<ChatCompletionResult> {
	const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
	const maxRetries = options.maxRetries ?? DEFAULT_MAX_RETRIES;
	const retryDelayMs = options.retryDelayMs ?? DEFAULT_RETRY_DELAY_MS;
	const temperature = options.temperature ?? DEFAULT_TEMPERATURE;
	const fetchFn = options.fetchFn ?? fetch;

	const endpoint = buildChatCompletionsUrl(config.baseUrl);
	const headers: Record<string, string> = {
		"Content-Type": "application/json",
	};
	if (config.apiKey?.trim()) {
		headers.Authorization = `Bearer ${config.apiKey.trim()}`;
	}

	const payload = JSON.stringify({
		model: config.model,
		messages,
		temperature,
		response_format: { type: "json_object" },
	});

	const retries = Math.max(0, maxRetries);
	const log = options.log ?? (() => undefined);

	for (let attempt = 0; ; attempt++) {
		const label = `LLM request (${attempt + 1}/${retries})`;
		const startMs = performance.now();
		log(`${label} -> POST ${endpoint} (model=${config.model}, messages=${messages.length}, timeout=${timeoutMs}ms)`);
		try {
			const response = await fetchFn(endpoint, {
				method: "POST",
				headers,
				body: payload,
				signal: AbortSignal.timeout(timeoutMs),
				timeout: false,
			});

			if (!response.ok) {
				const errText = (await response.text()).slice(0, 200);
				const httpError = new Error(`LLM HTTP ${response.status}: ${errText || response.statusText}`);
				if (isRetryableStatus(response.status) && attempt < retries) {
					log(`${label} failed: ${httpError.message} (retrying)`, performance.now() - startMs);
					await Bun.sleep(retryDelayMs * (attempt + 1));
					continue;
				}
				throw httpError;
			}

			const rawJson: unknown = await response.json();
			const parsed = ChatCompletionEnvelopeSchema.safeParse(rawJson);
			if (!parsed.success) {
				throw new Error("Invalid OpenAI chat completion response envelope");
			}

			const content = parsed.data.choices[0]?.message.content ?? "";
			const promptTokens = parsed.data.usage?.prompt_tokens ?? 0;
			const completionTokens = parsed.data.usage?.completion_tokens ?? 0;
			const totalTokens = parsed.data.usage?.total_tokens ?? (promptTokens + completionTokens);

			const elapsedMs = performance.now() - startMs;
			const rate = (completionTokens / (Math.max(elapsedMs, 1) / 1_000)).toFixed(1);
			log(`${label} <- HTTP ${response.status} (model=${config.model}, inputTokens=${promptTokens}, outputTokens=${completionTokens}, rate=${rate} tokens/s)`, elapsedMs);
			return {
				content,
				usage: { promptTokens, completionTokens, totalTokens },
			};
		} catch (error) {
			const err = error instanceof Error ? error : new Error(String(error));
			const isClientHttpError = /^LLM HTTP 4\d\d:/.test(err.message) && !err.message.startsWith("LLM HTTP 429:");
			const willRetry = !isClientHttpError && attempt < retries;
			log(`${label} failed: ${err.message}${willRetry ? " (retrying)" : ""}`, performance.now() - startMs);
			if (!willRetry) {
				throw err;
			}
			await Bun.sleep(retryDelayMs * (attempt + 1));
		}
	}
}

/**
 * Requests an exploit plan from the LLM and validates it with `parseLLMPlanResponse`.
 * Never throws; returns `fallbackUsed: true` with an empty plan when unconfigured, unreachable, or schema-invalid.
 */
export async function requestValidatedPlan(
	config: LLMConfig | undefined,
	messages: ChatMessage[],
	options: LLMClientOptions = {},
): Promise<LLMPlanResult> {
	if (!config) {
		return {
			ok: false,
			fallbackUsed: true,
			plan: { hypotheses: [] },
			usage: ZERO_USAGE,
			reason: "LLM is not configured; falling back to deterministic heuristics",
		};
	}

	try {
		const completion = await requestChatCompletion(config, messages, options);
		const validated = parseLLMPlanResponse(completion.content);
		options.log?.(validated.ok ? `LLM plan parsed: hypotheses=${validated.value.hypotheses.length}` : `LLM plan rejected: ${validated.error}`);
		if (!validated.ok) {
			return {
				ok: false,
				fallbackUsed: true,
				plan: { hypotheses: [] },
				usage: completion.usage,
				reason: `Schema validation failed (${validated.error}); falling back to deterministic heuristics`,
			};
		}

		return {
			ok: true,
			fallbackUsed: false,
			plan: validated.value,
			usage: completion.usage,
		};
	} catch (error) {
		return {
			ok: false,
			fallbackUsed: true,
			plan: { hypotheses: [] },
			usage: ZERO_USAGE,
			reason: `LLM request failed (${getErrorMessage(error)}); falling back to deterministic heuristics`,
		};
	}
}
