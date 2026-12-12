import {
	mkdir,
	mkdtemp,
	readdir,
	rm,
	writeFile,
} from "node:fs/promises";
import {
	tmpdir,
} from "node:os";
import {
	join,
} from "node:path";

import {
	afterEach,
	beforeEach,
	describe,
	expect,
	it,
} from "bun:test";
import {
	z,
} from "zod";

import {
	type ReconCacheConfig,
} from "@/types/index.ts";
import {
	createItemCache,
	hashCacheKey,
	isCacheFresh,
	ITEM_CACHE_SCHEMA_VERSION,
	pruneCacheDir,
	resolveCacheItemFile,
	resolveTargetCacheDir,
	toCacheTarget,
} from "@/utils/index.ts";



const NOW = Date.parse("2026-12-12T00:00:00.000Z");
const Schema = z.object({ n: z.number() });

let dir = "";
let config: ReconCacheConfig;



beforeEach(async () => {
	dir = await mkdtemp(join(tmpdir(), "difflux-item-cache-"));
	config = { dir, ttlMs: 60_000, toolVersion: "1.0.0" };
});

afterEach(async () => {
	await rm(dir, { recursive: true, force: true });
});



describe("item cache helpers", () => {
	it("hashes keys independent of property order", () => {
		expect(hashCacheKey({ a: 1, b: [{ y: 2, x: 1 }] })).toBe(hashCacheKey({ b: [{ x: 1, y: 2 }], a: 1 }));
		expect(hashCacheKey({ a: 1 })).not.toBe(hashCacheKey({ a: 2 }));
		expect(hashCacheKey(undefined)).toHaveLength(64);
	});

	it("normalizes URLs, host:port, hosts, and CIDRs to target identities", () => {
		expect(toCacheTarget("http://App.local:8080/x?y=1")).toBe("app.local");
		expect(toCacheTarget("http://[::1]:80/")).toBe("::1");
		expect(toCacheTarget("10.0.0.5:22")).toBe("10.0.0.5");
		expect(toCacheTarget("vtcsec:21")).toBe("vtcsec");
		expect(toCacheTarget("192.168.56.0/24")).toBe("192.168.56.0/24");
		expect(resolveTargetCacheDir(dir, "10.0.0.5")).toBe(join(dir, hashCacheKey("10.0.0.5").slice(0, 16)));
		for (const unsafe of ["../../etc", "a/b\\c", "x\u0000y", "::"]) expect(resolveTargetCacheDir(dir, unsafe)).toMatch(new RegExp(`^${dir}/[0-9a-f]{16}$`));
		expect(resolveCacheItemFile(dir, "verify", "10.0.0.5", { k: 1 })).toMatch(/\/[0-9a-f]{16}\/verify\/[0-9a-f]{16}\.json$/);
		expect(isCacheFresh(new Date(NOW).toISOString(), 10, NOW + 10)).toBe(true);
		expect(isCacheFresh(new Date(NOW + 1).toISOString(), 10, NOW)).toBe(false);
	});
});

describe("createItemCache", () => {
	it("is disabled without a cache config", () => {
		expect(createItemCache(undefined)).toBeUndefined();
	});

	it("stores items per target and namespace with their own createdAt and meta.json", async () => {
		const cache = createItemCache(config, () => NOW)!;
		await cache.set("verify", "10.0.0.5", { probe: 1 }, { n: 1 });
		await cache.set("llm", "10.0.0.5", { probe: 1 }, { n: 2 });
		expect(await cache.get("verify", "10.0.0.5", { probe: 1 }, Schema)).toEqual({ n: 1 });
		expect(await cache.get("llm", "10.0.0.5", { probe: 1 }, Schema)).toEqual({ n: 2 });
		expect(await cache.get("verify", "10.0.0.6", { probe: 1 }, Schema)).toBeUndefined();

		const targetDir = resolveTargetCacheDir(dir, "10.0.0.5");
		expect((await readdir(targetDir)).sort()).toEqual(["llm", "meta.json", "verify"]);
		expect(JSON.parse(await Bun.file(join(targetDir, "meta.json")).text())).toEqual({ target: "10.0.0.5", updatedAt: new Date(NOW).toISOString() });
		const item = JSON.parse(await Bun.file(resolveCacheItemFile(dir, "verify", "10.0.0.5", { probe: 1 })).text()) as Record<string, unknown>;
		expect(item).toEqual({ schemaVersion: ITEM_CACHE_SCHEMA_VERSION, toolVersion: "1.0.0", createdAt: new Date(NOW).toISOString(), value: { n: 1 } });
	});

	it("deletes expired, corrupt, shape-mismatched, and version-mismatched items on read", async () => {
		await createItemCache(config, () => NOW)!.set("verify", "h", "expired", { n: 1 });
		expect(await createItemCache(config, () => NOW + 60_001)!.get("verify", "h", "expired", Schema)).toBeUndefined();
		expect(await Bun.file(resolveCacheItemFile(dir, "verify", "h", "expired")).exists()).toBe(false);

		const cache = createItemCache(config, () => NOW)!;
		await cache.set("verify", "h", "shape", { n: "x" });
		await cache.set("verify", "h", "corrupt", { n: 1 });
		await writeFile(resolveCacheItemFile(dir, "verify", "h", "corrupt"), "{");
		await createItemCache({ ...config, toolVersion: "0.9.0" }, () => NOW)!.set("verify", "h", "tool", { n: 1 });
		for (const key of ["shape", "corrupt", "tool"]) {
			expect(await cache.get("verify", "h", key, Schema)).toBeUndefined();
			expect(await Bun.file(resolveCacheItemFile(dir, "verify", "h", key)).exists()).toBe(false);
		}
	});
});

describe("pruneCacheDir", () => {
	it("removes expired items and emptied target dirs while keeping fresh items and foreign content", async () => {
		const cache = createItemCache(config, () => NOW)!;
		await cache.set("nuclei", "fresh", "a", { n: 1 });
		await createItemCache(config, () => NOW - 120_000)!.set("verify", "stale", "a", { n: 1 });
		await writeFile(join(dir, "legacy.json"), "{}");
		await mkdir(join(dir, "foreign"));
		await writeFile(join(dir, "foreign", "notes.txt"), "keep");
		await mkdir(join(dir, "empty"));
		await writeFile(join(resolveTargetCacheDir(dir, "fresh"), "nuclei", "bad.json"), "{");

		expect(await pruneCacheDir(config, NOW)).toBe(3);
		expect((await readdir(dir)).sort()).toEqual(["foreign", resolveTargetCacheDir(dir, "fresh").slice(dir.length + 1)].sort());
		expect(await pruneCacheDir({ ...config, dir: join(dir, "missing") })).toBe(0);
	});
});
