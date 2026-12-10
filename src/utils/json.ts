import {
	type z,
} from "zod";

import {
	type LLMPlanResponse,
	type ValidationResult,
} from "@/types/index.ts";

import {
	getErrorMessage,
} from "./helpers.ts";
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
		return { ok: false, error: `Failed to parse JSON: ${getErrorMessage(error)}` };
	}
}

/** Parses newline-delimited JSON (JSONL) and validates each line against `schema`, skipping malformed lines. */
export function parseJsonlWithSchema<T>(jsonl: string, schema: z.ZodType<T>): T[] {
	const results: T[] = [];
	for (const line of jsonl.split(/\r?\n/)) {
		const trimmed = line.trim();
		if (!trimmed) continue;

		let raw: unknown;
		try {
			raw = JSON.parse(trimmed);
		} catch {
			continue;
		}

		const parsed = schema.safeParse(raw);
		if (parsed.success) {
			results.push(parsed.data);
		}
	}
	return results;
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
