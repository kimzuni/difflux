import {
	mkdir,
} from "node:fs/promises";
import {
	join,
} from "node:path";

import {
	type AttackSurfaceGraph,
} from "@/types/index.ts";
import {
	AttackSurfaceGraphSchema,
	getErrorMessage,
} from "@/utils/index.ts";



/**
 * Parses and validates a serialized `AttackSurfaceGraph` JSON string against `AttackSurfaceGraphSchema`.
 * @throws {Error} If the input is not valid JSON or fails schema validation.
 */
export function parseAttackSurfaceGraphJson(rawJson: string): AttackSurfaceGraph {
	let parsed: unknown;
	try {
		parsed = JSON.parse(rawJson);
	} catch (error) {
		throw new Error(`Invalid graph JSON: ${getErrorMessage(error)}`, { cause: error });
	}

	const result = AttackSurfaceGraphSchema.safeParse(parsed);
	if (!result.success) {
		const issue = result.error.issues[0];
		const path = issue?.path.length ? ` (${issue.path.join(".")})` : "";
		throw new Error(`Invalid AttackSurfaceGraph schema${path}: ${issue?.message ?? "validation failed"}`);
	}

	return result.data;
}

/** Writes `graph` as formatted JSON to `<outputDir>/graph.json` and returns the written file path. */
export async function writeAttackSurfaceGraph(
	graph: AttackSurfaceGraph,
	outputDir: string,
): Promise<string> {
	await mkdir(outputDir, { recursive: true });
	const graphPath = join(outputDir, "graph.json");
	await Bun.write(graphPath, `${JSON.stringify(graph, null, "\t")}\n`);
	return graphPath;
}

/**
 * Loads and validates a saved `graph.json` file from disk.
 * @throws {Error} If the file does not exist, cannot be read, or fails `AttackSurfaceGraphSchema` validation.
 */
export async function loadAttackSurfaceGraph(filePath: string): Promise<AttackSurfaceGraph> {
	const file = Bun.file(filePath);
	if (!(await file.exists())) {
		throw new Error(`Graph file not found: ${filePath}`);
	}
	const raw = await file.text();
	return parseAttackSurfaceGraphJson(raw);
}
