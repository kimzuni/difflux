import chalk from "chalk";



/** Callback emitting stage-scoped debug messages when `--debug` is enabled. */
export type DebugLogger = (stage: string, message: string) => void;



/** Extracts a readable error message from any thrown `unknown` value. */
export function getErrorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

/** Returns the trimmed string when non-empty, or `undefined` otherwise. */
export function nonEmpty(value?: string): string | undefined {
	const trimmed = value?.trim();
	return trimmed && trimmed.length > 0 ? trimmed : undefined;
}

/** Converts arbitrary text into a lowercase ASCII hyphenated slug bounded by `maxLength`. */
export function slugify(value: string, maxLength = 48): string {
	return value
		.toLowerCase()
		.replace(/[^a-z0-9]+/g, "-")
		.replace(/^-+|-+$/g, "")
		.slice(0, maxLength);
}

/** Looks up an HTTP header value by case-insensitive key name. */
export function getHeaderCaseInsensitive(
	headers: Record<string, string> | undefined,
	name: string,
): string | undefined {
	if (!headers) return undefined;
	const target = name.toLowerCase();
	for (const [k, v] of Object.entries(headers)) {
		if (k.toLowerCase() === target) {
			return v;
		}
	}
	return undefined;
}

/** Checks whether an HTTP headers record contains `name` regardless of casing. */
export function hasHeaderCaseInsensitive(
	headers: Record<string, string> | undefined,
	name: string,
): boolean {
	return getHeaderCaseInsensitive(headers, name) !== undefined;
}

/** Appends `-H "Key: Value"` and optional `-H "Cookie: ..."` arguments to a CLI command vector. */
export function appendHeaderFlags(
	args: string[],
	headers?: Record<string, string>,
	cookies?: string[],
): void {
	for (const [k, v] of Object.entries(headers ?? {})) {
		args.push("-H", `${k}: ${v}`);
	}
	if (cookies && cookies.length > 0) {
		args.push("-H", `Cookie: ${cookies.join("; ")}`);
	}
}

/** Creates a stage-scoped stderr debug logger, returning a no-op when `enabled` is false. */
export function createDebugLogger(
	enabled = false,
	write: (line: string) => void = console.error,
): DebugLogger {
	if (!enabled) {
		return () => undefined;
	}
	return (stage: string, message: string) => {
		write(`${chalk.dim(`[debug][${stage}]`)} ${message}`);
	};
}
