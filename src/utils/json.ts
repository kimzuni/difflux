import {
	type LLMPlanResponse,
	type ValidationResult,
} from "@/types/index.ts";

import {
	LLMPlanResponseSchema,
} from "./schemas.ts";



/** Removes an enclosing Markdown `json` or plain code fence from raw text. */
export function stripMarkdownCodeFence(raw: string): string {
	const trimmed = raw.trim();
	const fenceMatch = /^```(?:json)?\s*\n?([\s\S]*?)\n?```$/i.exec(trimmed);
	return fenceMatch?.[1]?.trim() ?? trimmed;
}

/** Parses a JSON string (stripping optional Markdown fences) into an `unknown` value. */
export function parseJsonUnknown(raw: string): ValidationResult<unknown> {
	try {
		const cleaned = stripMarkdownCodeFence(raw);
		const parsed: unknown = JSON.parse(cleaned);
		return { ok: true, value: parsed };
	} catch (error) {
		const message = error instanceof Error ? error.message : String(error);
		return { ok: false, error: `Failed to parse JSON: ${message}` };
	}
}

/** Parses and validates an LLM exploit planner response from raw JSON text or an unknown object. */
export function parseLLMPlanResponse(input: unknown): ValidationResult<LLMPlanResponse> {
	let data: unknown = input;
	if (typeof input === "string") {
		const parsed = parseJsonUnknown(input);
		if (!parsed.ok) {
			return parsed;
		}
		data = parsed.value;
	}

	const result = LLMPlanResponseSchema.safeParse(data);
	if (!result.success) {
		const issue = result.error.issues[0];
		const path = issue?.path.join(".") ?? "";
		return {
			ok: false,
			error: `Invalid LLM plan response${path ? ` (${path})` : ""}: ${issue?.message ?? "validation failed"}`,
		};
	}

	return { ok: true, value: result.data };
}
