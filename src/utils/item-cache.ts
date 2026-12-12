import {
	createHash,
} from "node:crypto";
import {
	mkdir,
	readdir,
	rm,
} from "node:fs/promises";
import {
	join,
} from "node:path";

import {
	z,
} from "zod";

import {
	type ReconCacheConfig,
} from "@/types/index.ts";

/** Bump whenever the item file envelope or a cached value shape changes, so older items are discarded. */
export const ITEM_CACHE_SCHEMA_VERSION = 1;

/** Per-target cache subdirectories: run-level `recon`, and item-level `nuclei`, `verify`, and `llm`. */
export const CACHE_NAMESPACES = ["recon", "nuclei", "verify", "llm"] as const;

const ItemEnvelopeSchema = z.object({
	schemaVersion: z.number(),
	toolVersion: z.string(),
	createdAt: z.string(),
	value: z.unknown(),
});

const PruneEnvelopeSchema = z.object({ toolVersion: z.string(), createdAt: z.string() });



/** Cache subdirectory under a target directory. */
export type CacheNamespace = typeof CACHE_NAMESPACES[number];

/** Item-level cache: every item is its own file with its own `createdAt` and expires independently. */
export interface ItemCache {
	/** Returns the fresh value stored for `key`, deleting expired, invalid, or version-mismatched items. */
	get<T>(namespace: CacheNamespace, target: string, key: unknown, schema: z.ZodType<T, unknown>): Promise<T | undefined>;
	/** Stores `value` for `key` and refreshes the target's `meta.json`. */
	set(namespace: CacheNamespace, target: string, key: unknown, value: unknown): Promise<void>;
}



function stableValue(value: unknown): unknown {
	if (Array.isArray(value)) return value.map(stableValue);
	if (value && typeof value === "object") {
		return Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => [k, stableValue(v)]));
	}
	return value;
}

/** Hashes `key` with SHA-256 over JSON with recursively sorted object keys, so property order never changes the hash. */
export function hashCacheKey(key: unknown): string {
	return createHash("sha256").update(JSON.stringify(stableValue(key)) ?? "undefined").digest("hex");
}

/** Normalizes a URL, `host:port`, host, or CIDR to the cache target identity (URL hostname when parseable). */
export function toCacheTarget(raw: string): string {
	return (URL.parse(raw)?.hostname ?? "").replace(/^\[|\]$/g, "") || raw.replace(/:\d+$/, "").toLowerCase();
}

/**
 * Resolves `<dir>/<sha256(target)[0:16]>` for `target`. The directory name is hash-only so arbitrary target input
 * never reaches the filesystem path; `meta.json` inside records the original target.
 */
export function resolveTargetCacheDir(dir: string, target: string): string {
	return join(dir, hashCacheKey(target).slice(0, 16));
}

/** Resolves the item file `<target dir>/<namespace>/<sha256(key)[0:16]>.json`. */
export function resolveCacheItemFile(dir: string, namespace: CacheNamespace, target: string, key: unknown): string {
	return join(resolveTargetCacheDir(dir, target), namespace, `${hashCacheKey(key).slice(0, 16)}.json`);
}

/** Returns whether `createdAt` (ISO time) is within `ttlMs` of `now`. */
export function isCacheFresh(createdAt: string, ttlMs: number, now: number): boolean {
	const age = now - Date.parse(createdAt);
	return age >= 0 && age <= ttlMs;
}

/** Writes `<targetDir>/meta.json` identifying the original target for debugging. */
export async function writeTargetMeta(targetDir: string, target: string, now: number): Promise<void> {
	await Bun.write(join(targetDir, "meta.json"), `${JSON.stringify({ target, updatedAt: new Date(now).toISOString() }, null, "\t")}\n`);
}

/** Creates the item-level cache, or `undefined` when caching is disabled. */
export function createItemCache(cache: ReconCacheConfig | undefined, now: () => number = Date.now): ItemCache | undefined {
	if (!cache) return undefined;
	return {
		get: async (namespace, target, key, schema) => {
			const filePath = resolveCacheItemFile(cache.dir, namespace, target, key);
			const file = Bun.file(filePath);
			if (!await file.exists()) return undefined;
			try {
				const envelope = ItemEnvelopeSchema.parse(JSON.parse(await file.text()));
				const value = schema.safeParse(envelope.value);
				const valid = envelope.schemaVersion === ITEM_CACHE_SCHEMA_VERSION && envelope.toolVersion === cache.toolVersion && isCacheFresh(envelope.createdAt, cache.ttlMs, now());
				if (valid && value.success) return value.data;
			} catch {
				// Corrupt items are deleted below.
			}
			await rm(filePath, { force: true });
			return undefined;
		},
		set: async (namespace, target, key, value) => {
			const targetDir = resolveTargetCacheDir(cache.dir, target);
			await mkdir(join(targetDir, namespace), { recursive: true });
			const envelope = { schemaVersion: ITEM_CACHE_SCHEMA_VERSION, toolVersion: cache.toolVersion, createdAt: new Date(now()).toISOString(), value };
			await Bun.write(resolveCacheItemFile(cache.dir, namespace, target, key), `${JSON.stringify(envelope, null, "\t")}\n`);
			await writeTargetMeta(targetDir, target, now());
		},
	};
}

async function listDir(path: string): Promise<string[]> {
	try {
		return await readdir(path);
	} catch {
		return [];
	}
}

async function isPrunable(filePath: string, cache: ReconCacheConfig, now: number): Promise<boolean> {
	try {
		const envelope = PruneEnvelopeSchema.parse(JSON.parse(await Bun.file(filePath).text()));
		return envelope.toolVersion !== cache.toolVersion || !isCacheFresh(envelope.createdAt, cache.ttlMs, now);
	} catch {
		return true;
	}
}

/**
 * Deletes expired, unreadable, or tool-version-mismatched items under every target directory, then removes target
 * directories left without items. Stray top-level files from older cache layouts are deleted too.
 * @returns Number of item files removed.
 */
export async function pruneCacheDir(cache: ReconCacheConfig, now = Date.now()): Promise<number> {
	let removed = 0;
	for (const name of await listDir(cache.dir)) {
		const targetDir = join(cache.dir, name);
		if (name.endsWith(".json")) {
			await rm(targetDir, { force: true });
			removed++;
			continue;
		}
		let remaining = 0;
		for (const namespace of CACHE_NAMESPACES) {
			for (const item of (await listDir(join(targetDir, namespace))).filter((n) => n.endsWith(".json"))) {
				if (await isPrunable(join(targetDir, namespace, item), cache, now)) {
					await rm(join(targetDir, namespace, item), { force: true });
					removed++;
				} else {
					remaining++;
				}
			}
		}
		if (remaining === 0 && (await listDir(targetDir)).every((n) => n === "meta.json" || (CACHE_NAMESPACES as readonly string[]).includes(n))) {
			await rm(targetDir, { recursive: true, force: true });
		}
	}
	return removed;
}
