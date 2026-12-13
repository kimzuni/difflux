import {
	join,
} from "node:path";

import {
	z,
} from "zod";



/** GitHub REST endpoint returning the latest published release of `difflux`. */
const GITHUB_LATEST_RELEASE_URL = "https://api.github.com/repos/kimzuni/difflux/releases/latest";

/** Human-facing releases page linked in the update notice. */
export const RELEASES_PAGE_URL = "https://github.com/kimzuni/difflux/releases/latest";

/** Cache file under the output directory recording the last check time and discovered version. */
const UPDATE_CHECK_CACHE_FILE = ".update-check.json";

/** Minimum interval between network checks; a fresh cache within this window skips the request. */
const UPDATE_CHECK_TTL_MS = 3_600_000;

/** Outbound timeout for the latest-release request in milliseconds. */
const DEFAULT_UPDATE_CHECK_TIMEOUT_MS = 3_000;

/** Setting this environment variable to any non-empty value disables the update check entirely. */
export const UPDATE_CHECK_DISABLE_ENV = "DIFFLUX_NO_UPDATE_CHECK";

const UpdateCacheSchema = z.object({
	checkedAt: z.number(),
	latestVersion: z.string().optional(),
});



/** Minimal `fetch` shape used by the update check, so test doubles need not implement `fetch.preconnect`. */
export type UpdateFetchFn = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

/** Injectable collaborators for `checkForUpdate`, defaulting to real `fetch`, `Date.now`, and `process.env`. */
export interface UpdateCheckDependencies {
	fetchFn?: UpdateFetchFn;
	now?: () => number;
	/** Outbound request timeout in milliseconds (default `3000`). */
	timeoutMs?: number;
	/** Environment source checked for `DIFFLUX_NO_UPDATE_CHECK` (default `process.env`). */
	env?: Record<string, string | undefined>;
}



/** Compares dotted version strings, returning `true` when `latest` is strictly greater than `current`. */
export function isNewerVersion(current: string, latest: string): boolean {
	const a = current.split(".").map((p) => Number.parseInt(p, 10) || 0);
	const b = latest.split(".").map((p) => Number.parseInt(p, 10) || 0);
	for (let i = 0; i < Math.max(a.length, b.length); i++) {
		const x = a[i] ?? 0;
		const y = b[i] ?? 0;
		if (y !== x) return y > x;
	}
	return false;
}

async function readUpdateCache(cacheFile: string): Promise<z.infer<typeof UpdateCacheSchema> | undefined> {
	try {
		const file = Bun.file(cacheFile);
		if (!await file.exists()) return undefined;
		return UpdateCacheSchema.parse(JSON.parse(await file.text()));
	} catch {
		return undefined;
	}
}

async function writeUpdateCache(cacheFile: string, value: z.infer<typeof UpdateCacheSchema>): Promise<void> {
	try {
		await Bun.write(cacheFile, `${JSON.stringify(value, null, "\t")}\n`);
	} catch {
		// Cache write failures must never surface to the user.
	}
}

async function fetchLatestVersion(fetchFn: UpdateFetchFn, timeoutMs: number): Promise<string | undefined> {
	const res = await fetchFn(GITHUB_LATEST_RELEASE_URL, {
		headers: { "Accept": "application/vnd.github+json", "User-Agent": "difflux-cli" },
		signal: AbortSignal.timeout(timeoutMs),
	});
	if (!res.ok) return undefined;
	const data = await res.json() as { tag_name?: unknown };
	const tag = typeof data.tag_name === "string" ? data.tag_name.trim().replace(/^v/i, "") : "";
	return tag.length > 0 ? tag : undefined;
}

async function resolveLatestVersion(outputDir: string, deps: UpdateCheckDependencies): Promise<string | undefined> {
	const now = deps.now ?? Date.now;
	const cacheFile = join(outputDir, UPDATE_CHECK_CACHE_FILE);
	const cached = await readUpdateCache(cacheFile);
	const age = cached ? now() - cached.checkedAt : undefined;
	if (age !== undefined && age >= 0 && age <= UPDATE_CHECK_TTL_MS) return cached!.latestVersion;

	let latest: string | undefined;
	try {
		latest = await fetchLatestVersion(deps.fetchFn ?? fetch, deps.timeoutMs ?? DEFAULT_UPDATE_CHECK_TIMEOUT_MS);
	} catch {
		latest = undefined;
	}
	await writeUpdateCache(cacheFile, { checkedAt: now(), ...(latest ? { latestVersion: latest } : {}) });
	return latest;
}

/**
 * Returns the latest release version when it is newer than `currentVersion`, otherwise `undefined`.
 * Skipped entirely when `DIFFLUX_NO_UPDATE_CHECK` is set to a non-empty value. The result is cached in
 * `<outputDir>/.update-check.json` for an hour to avoid repeated requests, and every failure (network, parse, or
 * cache I/O) is swallowed so the check never interferes with the command being run.
 */
export async function checkForUpdate(outputDir: string, currentVersion: string, deps: UpdateCheckDependencies = {}): Promise<string | undefined> {
	if ((deps.env ?? process.env)[UPDATE_CHECK_DISABLE_ENV]?.trim()) return undefined;
	try {
		const latest = await resolveLatestVersion(outputDir, deps);
		return latest && isNewerVersion(currentVersion, latest) ? latest : undefined;
	} catch {
		return undefined;
	}
}
