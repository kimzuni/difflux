import {
	access,
	copyFile,
	mkdir,
	writeFile,
} from "node:fs/promises";
import {
	dirname,
	resolve,
} from "node:path";

import {
	getErrorMessage,
} from "@/utils/index.ts";



/** Default remote wordlist URL downloaded to `wordlists/common.txt` when no local or bundled wordlist exists. */
const SECLISTS_REF = "master";
export const DEFAULT_WORDLIST_URL = `https://raw.githubusercontent.com/danielmiessler/SecLists/${SECLISTS_REF}/Discovery/Web-Content/common.txt`;

/** Environment variable set inside container images pointing to the immutable bundled default wordlist. */
export const BUNDLED_WORDLIST_ENV = "DIFFLUX_BUNDLED_WORDLIST";



/** Options controlling container bundled-wordlist bootstrap into `<cwd>/wordlists/common.txt`. */
export interface SyncBundledWordlistOptions {
	cwd?: string;
	env?: Record<string, string | undefined>;
	fileExistsFn?: (path: string) => Promise<boolean>;
}

/** Options controlling local wordlist resolution, container bundled copy, and remote fallback download. */
export interface WordlistResolveOptions extends SyncBundledWordlistOptions {
	explicitPath?: string;
	defaultUrl?: string;
	/** HTTP download timeout in milliseconds when fetching the fallback wordlist (default: `15000`). */
	timeoutMs?: number;
	fetchFn?: (url: string, init?: RequestInit) => Promise<Response>;
}

/** Result returned by `ensureWordlistFile`, throwing only when an explicit `--wordlist` file is missing. */
export interface ResolvedWordlist {
	path: string | null;
	warning?: string;
}



/** Checks whether a file exists and is readable at `filePath`. */
export async function fileExists(filePath: string): Promise<boolean> {
	try {
		await access(filePath);
		return true;
	} catch {
		return false;
	}
}

/**
 * Resolves the default `wordlists/common.txt` path across `<cwd>`, compiled binary directory, and container bundled path.
 * Returns the first existing candidate, or `<cwd>/wordlists/common.txt` when none exists yet.
 */
export async function resolveDefaultWordlistPath(
	cwd = process.cwd(),
	fileExistsFn: (path: string) => Promise<boolean> = fileExists,
	env: Record<string, string | undefined> = process.env,
): Promise<string> {
	const bundled = env[BUNDLED_WORDLIST_ENV]?.trim();
	const candidates = [
		resolve(cwd, "wordlists", "common.txt"),
		resolve(dirname(process.execPath), "wordlists", "common.txt"),
		...(bundled ? [bundled] : []),
	];
	for (const candidate of candidates) {
		if (await fileExistsFn(candidate)) {
			return candidate;
		}
	}
	return candidates[0]!;
}

/**
 * Copies the container-bundled wordlist (`DIFFLUX_BUNDLED_WORDLIST`) into `<cwd>/wordlists/common.txt` when absent.
 * Returns `null` outside container environments or if the bundled source does not exist.
 */
export async function syncBundledWordlist(
	options: SyncBundledWordlistOptions = {},
): Promise<string | null> {
	const env = options.env ?? process.env;
	const bundledPath = env[BUNDLED_WORDLIST_ENV]?.trim();
	if (!bundledPath) {
		return null;
	}

	const existsFn = options.fileExistsFn ?? fileExists;
	const targetPath = resolve(options.cwd ?? process.cwd(), "wordlists", "common.txt");
	if (await existsFn(targetPath)) {
		return targetPath;
	}
	if (!(await existsFn(bundledPath))) {
		return null;
	}

	try {
		await mkdir(dirname(targetPath), { recursive: true });
		await copyFile(bundledPath, targetPath);
		return targetPath;
	} catch {
		return bundledPath;
	}
}

/**
 * Resolves an explicit or local `wordlists/common.txt`; if missing, syncs from the container bundled wordlist
 * or downloads `DEFAULT_WORDLIST_URL` directly into `<cwd>/wordlists/common.txt`.
 * @throws {Error} If an explicit `--wordlist` path is provided but does not exist.
 */
export async function ensureWordlistFile(options: WordlistResolveOptions = {}): Promise<ResolvedWordlist> {
	const existsFn = options.fileExistsFn ?? fileExists;
	const explicit = options.explicitPath?.trim();
	if (explicit) {
		if (await existsFn(explicit)) {
			return { path: explicit };
		}
		throw new Error(`Wordlist file not found: "${explicit}"`);
	}

	const cwd = options.cwd ?? process.cwd();
	const targetPath = resolve(cwd, "wordlists", "common.txt");
	if (await existsFn(targetPath)) {
		return { path: targetPath };
	}

	const execCandidate = resolve(dirname(process.execPath), "wordlists", "common.txt");
	if (await existsFn(execCandidate)) {
		return { path: execCandidate };
	}

	const synced = await syncBundledWordlist({ cwd, env: options.env, fileExistsFn: existsFn });
	if (synced) {
		return { path: synced };
	}

	const url = options.defaultUrl ?? DEFAULT_WORDLIST_URL;
	const fetchFn = options.fetchFn ?? fetch;
	const timeoutMs = options.timeoutMs ?? 15_000;

	try {
		const res = await fetchFn(url, {
			method: "GET",
			signal: AbortSignal.timeout(timeoutMs),
		});
		if (!res.ok) {
			return {
				path: null,
				warning: `ffuf default wordlist download failed (HTTP ${res.status} from ${url}); skipping hidden path discovery`,
			};
		}
		const content = await res.text();
		if (!content.trim()) {
			return {
				path: null,
				warning: `ffuf default wordlist download returned empty content (${url}); skipping hidden path discovery`,
			};
		}
		await mkdir(dirname(targetPath), { recursive: true });
		await writeFile(targetPath, content, "utf8");
		return { path: targetPath };
	} catch (error) {
		return {
			path: null,
			warning: `ffuf default wordlist download failed (${getErrorMessage(error)}); skipping hidden path discovery`,
		};
	}
}
