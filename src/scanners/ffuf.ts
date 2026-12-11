import {
	randomUUID,
} from "node:crypto";
import {
	readFile,
	rm,
} from "node:fs/promises";
import {
	tmpdir,
} from "node:os";
import {
	join,
} from "node:path";

import {
	z,
} from "zod";

import {
	type EndpointNode,
} from "@/types/index.ts";
import {
	appendHeaderFlags,
	evaluateSubprocessResult,
	getErrorMessage,
	nonEmpty,
	runSubprocess,
	type SubprocessRunner,
} from "@/utils/index.ts";

import {
	isStaticAssetUrl,
} from "./katana.ts";
import {
	ensureWordlistFile,
} from "./wordlist.ts";



/** Default concurrent worker threads passed to `ffuf -t`. */
export const DEFAULT_FFUF_THREADS = 20;

/** Default bounded runtime in seconds passed to `ffuf -maxtime`. */
export const DEFAULT_FFUF_MAX_TIME_SEC = 30;

/** Default high-signal file extensions appended via `ffuf -e` during web path discovery. */
export const DEFAULT_FFUF_EXTENSIONS = [".php", ".html", ".txt", ".bak"] as const;

const FfufResultItemSchema = z.object({
	"url": z.string().min(1),
	"status": z.number().int().min(100).max(599),
	"length": z.number().int().nonnegative().optional(),
	"redirectlocation": z.string().optional(),
	"content-type": z.string().optional(),
});

const FfufOutputSchema = z.object({
	results: z.array(FfufResultItemSchema).nullable().optional(),
});



/** Options controlling `runFfufScan` execution, wordlist resolution, and test mocking. */
export interface FfufScanOptions {
	/** Wordlist file path passed to `ffuf -w` (defaults to `wordlists/common.txt` or cached remote fallback). */
	wordlistPath?: string;
	/** Concurrent worker threads passed to `ffuf -t` (default: `20`). */
	threads?: number;
	/** Maximum scan duration in seconds passed to `ffuf -maxtime` (default: `30`). */
	maxTimeSec?: number;
	/** File extensions passed to `ffuf -e` (defaults to `DEFAULT_FFUF_EXTENSIONS`; pass `[]` to omit). */
	extensions?: readonly string[];
	/** Subprocess hard timeout in milliseconds (default: `(maxTimeSec + 15) * 1000`). */
	timeoutMs?: number;
	/** Custom HTTP headers forwarded via `-H`. */
	headers?: Record<string, string>;
	/** Cookies forwarded via `-H "Cookie: ..."`. */
	cookies?: string[];
	/** Optional binary lookup override for unit testing. */
	whichFn?: (binary: string) => string | null;
	/** Optional wordlist file existence check override for unit testing. */
	fileExistsFn?: (path: string) => Promise<boolean>;
	/** Optional HTTP fetch override for remote default wordlist download testing. */
	fetchFn?: (url: string, init?: RequestInit) => Promise<Response>;
	/** Optional working directory override for resolving/saving `wordlists/common.txt`. */
	cwd?: string;
	/** Optional environment map override for container wordlist detection. */
	env?: Record<string, string | undefined>;
	/** Optional subprocess runner override for unit testing. */
	runCmd?: SubprocessRunner;
}

/** Structured result returned by `runFfufScan` without throwing on missing binary, wordlist, or scanner errors. */
export interface FfufScanResult {
	endpoints: EndpointNode[];
	warnings: string[];
	skipped: boolean;
}



/** Builds a safe argument vector for invoking `ffuf` with auto-calibration and bounded JSON output. */
export function buildFfufArgs(
	baseUrl: string,
	wordlistPath: string,
	outputFile: string,
	options: Pick<FfufScanOptions, "threads" | "maxTimeSec" | "extensions" | "headers" | "cookies"> = {},
): string[] {
	const normalizedBase = baseUrl.trim().replace(/\/+$/, "");
	const threads = options.threads ?? DEFAULT_FFUF_THREADS;
	const maxTimeSec = options.maxTimeSec ?? DEFAULT_FFUF_MAX_TIME_SEC;
	const extensions = (options.extensions ?? DEFAULT_FFUF_EXTENSIONS).map((e) => e.trim()).filter(Boolean);

	const args = [
		"ffuf",
		"-u",
		`${normalizedBase}/FUZZ`,
		"-w",
		wordlistPath,
		"-ac",
		"-t",
		String(threads),
		"-maxtime",
		String(maxTimeSec),
		"-s",
		"-of",
		"json",
		"-o",
		outputFile,
	];
	if (extensions.length > 0) {
		args.push("-e", extensions.join(","));
	}
	appendHeaderFlags(args, options.headers, options.cookies);
	return args;
}

/** Parses `ffuf -of json` output into deduplicated `EndpointNode` entries attributed to `source: "ffuf"`. */
export function parseFfufJson(rawJson: string): EndpointNode[] {
	if (!rawJson.trim()) {
		return [];
	}

	let decoded: unknown;
	try {
		decoded = JSON.parse(rawJson);
	} catch {
		return [];
	}

	const parsed = FfufOutputSchema.safeParse(decoded);
	if (!parsed.success || !parsed.data.results) {
		return [];
	}

	const endpoints: EndpointNode[] = [];
	const seen = new Set<string>();

	for (const item of parsed.data.results) {
		if (isStaticAssetUrl(item.url)) {
			continue;
		}

		let urlObj: URL;
		try {
			urlObj = new URL(item.url);
		} catch {
			continue;
		}

		const id = `GET:${urlObj.origin}${urlObj.pathname}`;
		if (seen.has(id)) {
			continue;
		}
		seen.add(id);

		const redirectLocation = nonEmpty(item.redirectlocation);

		endpoints.push({
			id,
			url: urlObj.toString(),
			method: "GET",
			path: urlObj.pathname,
			queryParams: [...new Set(urlObj.searchParams.keys())],
			formFields: [],
			headers: redirectLocation ? { location: redirectLocation } : {},
			statusCode: item.status,
			contentType: nonEmpty(item["content-type"]),
			authRequired: item.status === 401 || item.status === 403,
			attackSurfaceScore: 0,
			tags: [],
			source: "ffuf",
		});
	}

	return endpoints;
}

/**
 * Runs `ffuf` against `baseUrl` using a bounded wordlist scan and cleans up its temporary JSON output file.
 * Falls back to downloading and caching `DEFAULT_WORDLIST_URL` when local `wordlists/common.txt` is absent.
 * @throws {Error} If an explicit `options.wordlistPath` is provided but does not exist.
 */
export async function runFfufScan(
	baseUrl: string,
	options: FfufScanOptions = {},
): Promise<FfufScanResult> {
	const whichFn = options.whichFn ?? Bun.which.bind(Bun);
	const runCmd = options.runCmd ?? runSubprocess;
	const maxTimeSec = options.maxTimeSec ?? DEFAULT_FFUF_MAX_TIME_SEC;
	const timeoutMs = options.timeoutMs ?? (maxTimeSec + 15) * 1_000;

	if (options.wordlistPath?.trim()) {
		await ensureWordlistFile({
			explicitPath: options.wordlistPath,
			fileExistsFn: options.fileExistsFn,
		});
	}

	if (!whichFn("ffuf")) {
		return {
			endpoints: [],
			warnings: ["ffuf binary not found in PATH; skipping hidden path discovery"],
			skipped: true,
		};
	}

	const resolved = await ensureWordlistFile({
		explicitPath: options.wordlistPath,
		cwd: options.cwd,
		env: options.env,
		fileExistsFn: options.fileExistsFn,
		fetchFn: options.fetchFn,
		timeoutMs,
	});
	if (!resolved.path) {
		return {
			endpoints: [],
			warnings: resolved.warning ? [resolved.warning] : [],
			skipped: true,
		};
	}

	const tmpFile = join(tmpdir(), `difflux-ffuf-${randomUUID()}.json`);
	const args = buildFfufArgs(baseUrl, resolved.path, tmpFile, options);

	try {
		const res = await runCmd(args, timeoutMs);
		const warnings: string[] = [];
		let rawOutput = "";
		try {
			rawOutput = await readFile(tmpFile, "utf8");
		} catch {
			rawOutput = "";
		}

		const evalRes = evaluateSubprocessResult(
			"ffuf",
			baseUrl,
			{ ...res, stdout: rawOutput || res.stdout },
			timeoutMs,
		);
		warnings.push(...evalRes.warnings);

		if (!rawOutput.trim()) {
			return { endpoints: [], warnings, skipped: false };
		}
		return { endpoints: parseFfufJson(rawOutput), warnings, skipped: false };
	} catch (error) {
		return {
			endpoints: [],
			warnings: [`ffuf execution failed: ${getErrorMessage(error)}`],
			skipped: false,
		};
	} finally {
		await rm(tmpFile, { force: true });
	}
}
