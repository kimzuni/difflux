import {
	Chalk,
	type ChalkInstance,
} from "chalk";



/** Maximum characters kept for captured response, banner, and request excerpts in reports. */
export const EVIDENCE_SNIPPET_LIMIT = 250;

const SHELL_SAFE_ARG = /^[A-Za-z0-9_@%+=:,./-]+$/;
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g;



/** Callback emitting stage-scoped debug messages when `--verbose` is enabled; `durationMs` appends elapsed time. */
export type DebugLogger = (stage: string, message: string, durationMs?: number) => void;

/** Inputs used to determine whether ANSI terminal colors should be enabled. */
export interface ColorSupportOptions {
	noColor?: boolean;
	env?: Record<string, string | undefined>;
	isTTY?: boolean;
}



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

/** Wraps `value` in single quotes for POSIX shells, escaping embedded single quotes. */
export function shellQuote(value: string): string {
	return `'${value.replace(/'/g, "'\\''")}'`;
}

/** Returns `value` unchanged when it is a plain shell word, otherwise single-quotes it. */
export function shellArg(value: string): string {
	return SHELL_SAFE_ARG.test(value) ? value : shellQuote(value);
}

/** Normalizes line endings, strips control characters, and truncates captured text; `undefined` when empty. */
export function toEvidenceSnippet(value: string | undefined, limit = EVIDENCE_SNIPPET_LIMIT): string | undefined {
	const text = value?.replace(/\r\n?/g, "\n").replace(CONTROL_CHARS, "").trim();
	return text ? text.slice(0, limit) : undefined;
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

/**
 * Resolves an OpenAI-compatible endpoint URL (`chat/completions` or `models`) from `baseUrl`.
 * Appends `/v1/` only when `baseUrl` has no path component (e.g., `http://localhost:11434`),
 * preserving custom base paths such as `/v1` or Gemini's `/v1beta/openai`.
 */
export function buildOpenAiEndpoint(
	baseUrl: string,
	suffix: "chat/completions" | "models",
): string {
	const trimmed = baseUrl.trim().replace(/\/+$/, "");
	const stripped = trimmed.endsWith("/chat/completions")
		? trimmed.slice(0, -"/chat/completions".length)
		: trimmed.endsWith("/models")
			? trimmed.slice(0, -"/models".length)
			: trimmed;

	try {
		const hasPath = new URL(stripped).pathname.length > 1;
		return hasPath ? `${stripped}/${suffix}` : `${stripped}/v1/${suffix}`;
	} catch {
		return `${stripped}/v1/${suffix}`;
	}
}

/** Prepends `http://` to a scheme-less host, IP, `host:port`, or path target; existing schemes are kept. */
export function ensureUrlScheme(target: string): string {
	const trimmed = target.trim();
	return /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
}

/**
 * Builds an HTTP(S) base URL from a protocol-less target (`host[:port][/path]`), inferring the scheme
 * from the port: `443` yields `https://`, anything else `http://`. Non-web code keeps the bare target.
 */
export function toTargetBaseUrl(target: string): string {
	const url = new URL(ensureUrlScheme(target));
	if (url.port === "443") url.protocol = "https:";
	return url.toString();
}

/** Checks whether `rawUrl` parses cleanly as an `http:` or `https:` URL. */
export function isHttpUrl(rawUrl: string): boolean {
	try {
		const { protocol } = new URL(rawUrl);
		return protocol === "http:" || protocol === "https:";
	} catch {
		return false;
	}
}

/** Determines whether ANSI colors should be emitted based on `--no-color`, `NO_COLOR`, and TTY status. */
export function shouldUseColor(options: ColorSupportOptions = {}): boolean {
	if (options.noColor) return false;
	const env = options.env ?? process.env;
	if (env.NO_COLOR !== undefined && env.NO_COLOR !== "") return false;
	return options.isTTY ?? Boolean(process.stdout.isTTY);
}

/** Creates a `Chalk` instance with ANSI colors enabled or fully stripped based on `useColor`. */
export function createChalk(useColor: boolean): ChalkInstance {
	return new Chalk({ level: useColor ? 3 : 0 });
}

/** Formats an elapsed duration in milliseconds into a compact human-readable string (`ms`, `s`, or `m s`). */
export function formatDurationMs(durationMs: number): string {
	const safe = Math.max(0, durationMs);
	if (safe < 1_000) return `${Math.round(safe)}ms`;
	const seconds = safe / 1_000;
	if (seconds < 60) return `${seconds.toFixed(1)}s`;
	const minutes = Math.floor(seconds / 60);
	return `${minutes}m ${(seconds % 60).toFixed(1)}s`;
}

/** Parses an ISO-8601 (or any `Date`-parseable) timestamp string to epoch milliseconds; `undefined` if unparseable. */
export function toEpochMs(value?: string): number | undefined {
	if (!value) return undefined;
	const ms = Date.parse(value);
	return Number.isNaN(ms) ? undefined : ms;
}

/**
 * Formats a timestamp in the local timezone (honoring the `TZ` env var) as `YYYY-MM-DD HH:MM:SS`
 * via `Intl.DateTimeFormat`. Defaults to the current time.
 */
export function formatLocalDateTime(date: number | Date | Intl.FormattableTemporalObject = new Date()): string {
	return new Intl.DateTimeFormat("sv-SE", {
		dateStyle: "short",
		timeStyle: "medium",
	}).format(date);
}

/** Creates a stage-scoped stderr debug logger, returning a no-op when `enabled` is false. */
export function createDebugLogger(
	enabled = false,
	write: (line: string) => void = console.error,
	useColor = shouldUseColor(),
	date?: number | Date | Intl.FormattableTemporalObject,
): DebugLogger {
	if (!enabled) {
		return () => undefined;
	}
	const c = createChalk(useColor);
	return (stage: string, message: string, durationMs?: number) => {
		const body = /^skipped\b/i.test(message) ? c.dim(message) : message;
		const elapsed = durationMs !== undefined ? ` ${c.dim(`(${formatDurationMs(durationMs)})`)}` : "";

		write(`${c.dim(`[${formatLocalDateTime(date)}][${stage}]`)} ${body}${elapsed}`);
	};
}
