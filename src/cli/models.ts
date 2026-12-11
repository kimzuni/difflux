import chalk from "chalk";

import {
	getErrorMessage,
} from "@/utils/index.ts";



/** Connectivity and model-list probe result for the configured OpenAI-compatible LLM endpoint. */
export interface LLMCheckResult {
	configured: boolean;
	reachable: boolean;
	baseUrl?: string;
	model?: string;
	availableModels?: string[];
	statusCode?: number;
	message: string;
}

/** Injectable side-effect dependencies for deterministic unit testing of `fetchLlmModels`. */
export interface ModelsCheckDependencies {
	fetchFn?: (url: string, init?: RequestInit) => Promise<Response>;
	env?: Record<string, string | undefined>;
}



/** Normalizes `LLM_BASE_URL` into an OpenAI-compatible `/v1/models` endpoint URL. */
export function buildModelsEndpoint(baseUrl: string): string {
	const trimmed = baseUrl.replace(/\/+$/, "");
	return trimmed.endsWith("/v1") ? `${trimmed}/models` : `${trimmed}/v1/models`;
}

async function parseAvailableModels(response: Response): Promise<string[]> {
	try {
		const payload: unknown = await response.json();
		if (typeof payload !== "object" || payload === null || !("data" in payload)) {
			return [];
		}
		const data = (payload as { data?: unknown }).data;
		if (!Array.isArray(data)) {
			return [];
		}
		const ids = new Set<string>();
		for (const item of data as unknown[]) {
			if (typeof item === "object" && item !== null && "id" in item) {
				const rawId = (item as { id?: unknown }).id;
				if (typeof rawId === "string" && rawId.trim().length > 0) {
					ids.add(rawId.trim());
				}
			}
		}
		return [...ids];
	} catch {
		return [];
	}
}

/**
 * Probes `LLM_BASE_URL` via `GET /v1/models` and extracts available model IDs.
 * @param timeoutMs Request timeout in milliseconds.
 */
export async function fetchLlmModels(
	timeoutMs = 5_000,
	deps: ModelsCheckDependencies = {},
): Promise<LLMCheckResult> {
	const fetchFn = deps.fetchFn ?? fetch;
	const env = deps.env ?? process.env;

	const baseUrl = env.LLM_BASE_URL?.trim();
	const apiKey = env.LLM_API_KEY?.trim();
	const model = env.LLM_MODEL?.trim();

	if (!baseUrl) {
		return {
			configured: false,
			reachable: false,
			model,
			message: "LLM_BASE_URL is not set (will fall back to deterministic --no-ai mode)",
		};
	}

	const endpoint = buildModelsEndpoint(baseUrl);
	const headers: Record<string, string> = {};
	if (apiKey) {
		headers.Authorization = `Bearer ${apiKey}`;
	}

	try {
		const response = await fetchFn(endpoint, {
			method: "GET",
			headers,
			signal: AbortSignal.timeout(timeoutMs),
		});
		const availableModels = response.ok ? await parseAvailableModels(response) : undefined;
		return {
			configured: true,
			reachable: response.ok,
			baseUrl,
			model,
			availableModels,
			statusCode: response.status,
			message: response.ok
				? `Reachable (${endpoint} -> HTTP ${response.status})`
				: `Endpoint responded with HTTP ${response.status} (${endpoint})`,
		};
	} catch (error) {
		return {
			configured: true,
			reachable: false,
			baseUrl,
			model,
			message: `Connection failed (${endpoint}): ${getErrorMessage(error)}`,
		};
	}
}

/** Renders the indented model list lines and configured-model mismatch warning for a reachable LLM endpoint. */
export function formatLlmModelsSection(llm: LLMCheckResult, indent = "  "): string[] {
	const models = llm.availableModels ?? [];
	if (models.length === 0) {
		return [];
	}

	const lines: string[] = [`${indent}${chalk.bold("Models:")}`];
	for (const id of models) {
		if (llm.model && id === llm.model) {
			lines.push(`${indent}  ${chalk.green.bold(`* ${id} (selected)`)}`);
		} else {
			lines.push(`${indent}  - ${id}`);
		}
	}
	if (llm.model && !models.includes(llm.model)) {
		lines.push(`${indent}${chalk.yellow("[WARN]")} Configured model "${llm.model}" not found in server model list`);
	}
	return lines;
}

/** Formats the standalone terminal output for `difflux --models`. */
export function formatModelsOutput(llm: LLMCheckResult): string {
	if (!llm.configured) {
		return `${chalk.cyan("[INFO]")} ${llm.message}`;
	}
	if (!llm.reachable) {
		return `${chalk.yellow("[WARN]")} ${llm.message}`;
	}
	const modelLines = formatLlmModelsSection(llm, "");
	if (modelLines.length === 0) {
		return `${chalk.cyan("[INFO]")} No models returned by ${llm.baseUrl ?? "LLM endpoint"}`;
	}
	return modelLines.join("\n");
}
