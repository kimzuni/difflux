import {
	createHash,
} from "node:crypto";
import {
	mkdir,
	rm,
} from "node:fs/promises";
import {
	dirname,
	join,
} from "node:path";

import {
	z,
} from "zod";

import {
	type EndpointNode,
	type ReconCacheConfig,
	type ScanConfig,
	type ServiceNode,
} from "@/types/index.ts";
import {
	type DebugLogger,
	EndpointNodeSchema,
	formatDurationMs,
	pruneCacheDir,
	resolveTargetCacheDir,
	ServiceNodeSchema,
	toCacheTarget,
	writeTargetMeta,
} from "@/utils/index.ts";



/**
 * Default `Recon` cache lifetime in milliseconds (1 hour): long enough to iterate on Scan/Verify/report changes
 * without re-running nmap/ffuf/katana, short enough that newly opened ports or deployed paths are picked up the same day.
 */
export const DEFAULT_CACHE_TTL_MS = 3_600_000;

/** Bump whenever cached `Recon` data or the parsers producing it change shape, so older entries are discarded. */
export const RECON_CACHE_SCHEMA_VERSION = 1;

/** Warnings signalling partial `Recon` output (timeouts or scanner failures) that must not be cached. */
const PARTIAL_RECON_WARNING = /timed out|failed|exited with code/i;

const ReconCacheEntrySchema = z.object({
	schemaVersion: z.number(),
	toolVersion: z.string(),
	key: z.string(),
	identity: z.string(),
	createdAt: z.string(),
	services: z.array(ServiceNodeSchema),
	endpoints: z.array(EndpointNodeSchema),
});



/** `Recon` output persisted per target identity. */
export interface ReconCacheData {
	services: ServiceNode[];
	endpoints: EndpointNode[];
	warnings: string[];
}

/** `Recon` output plus whether it was served from the cache. */
export interface CachedReconResult extends ReconCacheData {
	cached: boolean;
}



function sha256(value: string): string {
	return createHash("sha256").update(value).digest("hex");
}

/**
 * Derives the run-level cache key and `<target dir>/recon/<options hash>.json` path for `identity` (`url:<URL>` or
 * `host:<ip>`) from every input that changes `Recon` output: schema/tool version, the target itself, nmap port mode,
 * fuzzing/wordlist flags, and request headers/cookies (hashed only).
 */
export function resolveReconCacheFile(config: ScanConfig, cache: ReconCacheConfig, identity: string): { key: string; filePath: string } {
	const key = sha256(JSON.stringify({
		schemaVersion: RECON_CACHE_SCHEMA_VERSION,
		toolVersion: cache.toolVersion,
		identity,
		nmap: config.nmap ?? { mode: "top-ports" },
		noFuzz: config.noFuzz === true,
		wordlistPath: config.wordlistPath ?? null,
		headers: Object.entries(config.headers).map(([name, value]) => [name.toLowerCase(), value]).sort(),
		cookies: [...config.cookies].sort(),
	}));
	const targetDir = resolveTargetCacheDir(cache.dir, toCacheTarget(identity.replace(/^(?:url|host):/, "")));
	return { key, filePath: join(targetDir, "recon", `${key.slice(0, 16)}.json`) };
}

async function readEntry(filePath: string): Promise<z.infer<typeof ReconCacheEntrySchema> | undefined> {
	try {
		const parsed = ReconCacheEntrySchema.safeParse(JSON.parse(await Bun.file(filePath).text()));
		return parsed.success ? parsed.data : undefined;
	} catch {
		return undefined;
	}
}

function isFresh(entry: z.infer<typeof ReconCacheEntrySchema>, cache: ReconCacheConfig, now: number): boolean {
	const age = now - Date.parse(entry.createdAt);
	return entry.schemaVersion === RECON_CACHE_SCHEMA_VERSION && entry.toolVersion === cache.toolVersion && age >= 0 && age <= cache.ttlMs;
}

/** Deletes expired, unreadable, or version-mismatched items across the whole cache directory and returns how many were removed. */
export function pruneReconCache(cache: ReconCacheConfig, now = Date.now()): Promise<number> {
	return pruneCacheDir(cache, now);
}

/**
 * Serves `Recon` output for `identity` from a fresh cache entry, or runs `run` and caches complete results.
 * Expired or mismatched entries are deleted; results with timeout/failure warnings are never cached.
 */
export async function withReconCache(
	config: ScanConfig,
	identity: string,
	log: DebugLogger,
	run: () => Promise<ReconCacheData>,
	now: () => number = Date.now,
): Promise<CachedReconResult> {
	const cache = config.cache;
	if (!cache) return { ...await run(), cached: false };

	const { key, filePath } = resolveReconCacheFile(config, cache, identity);
	const entry = await readEntry(filePath);
	if (entry?.key === key && entry.identity === identity && isFresh(entry, cache, now())) {
		log("Recon", `Recon cache hit for ${identity}: services=${entry.services.length}, endpoints=${entry.endpoints.length}, age=${formatDurationMs(now() - Date.parse(entry.createdAt))} (${filePath})`);
		return { services: entry.services, endpoints: entry.endpoints, warnings: [], cached: true };
	}
	if (await Bun.file(filePath).exists()) {
		await rm(filePath, { force: true });
		log("Recon", `Recon cache expired or invalid for ${identity}; deleted ${filePath}`);
	}

	const result = await run();
	const partial = result.warnings.filter((w) => PARTIAL_RECON_WARNING.test(w));
	if (partial.length > 0) {
		log("Recon", `skipped Recon cache save for ${identity} (${partial.length} timeout/failure warning(s))`);
		return { ...result, cached: false };
	}
	await mkdir(dirname(filePath), { recursive: true });
	await writeTargetMeta(dirname(dirname(filePath)), toCacheTarget(identity.replace(/^(?:url|host):/, "")), now());
	const saved = { schemaVersion: RECON_CACHE_SCHEMA_VERSION, toolVersion: cache.toolVersion, key, identity, createdAt: new Date(now()).toISOString(), services: result.services, endpoints: result.endpoints };
	await Bun.write(filePath, `${JSON.stringify(saved, null, "\t")}\n`);
	log("Recon", `Recon cache saved for ${identity}: ${filePath}`);
	return { ...result, cached: false };
}
