import {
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
	DEFAULT_CACHE_TTL_MS,
	pruneReconCache,
	resolveReconCacheFile,
	withReconCache,
} from "@/orchestrator/index.ts";
import {
	type ReconCacheConfig,
	type ScanConfig,
	type ServiceNode,
} from "@/types/index.ts";
import {
	resolveTargetCacheDir,
} from "@/utils/index.ts";



const SERVICE: ServiceNode = { host: "10.0.0.5", port: 22, protocol: "tcp", service: "ssh", isHttp: false, technologies: [] };
const NOW = Date.parse("2026-12-12T00:00:00.000Z");

let dir = "";



function makeConfig(overrides: Partial<ScanConfig> = {}): ScanConfig {
	return {
		target: "http://10.0.0.5/",
		scope: { rawTarget: "10.0.0.5", allowedHosts: ["10.0.0.5"], allowedCidrs: [], allowedPorts: [], allowSubdomains: false },
		noAi: true,
		outputDir: dir,
		cookies: [],
		headers: {},
		concurrency: 1,
		timeoutMs: 1_000,
		cache: { dir, ttlMs: 60_000, toolVersion: "1.0.0" },
		...overrides,
	};
}

function cacheOf(config: ScanConfig): ReconCacheConfig {
	return config.cache!;
}

beforeEach(async () => {
	dir = await mkdtemp(join(tmpdir(), "difflux-cache-"));
});

afterEach(async () => {
	await rm(dir, { recursive: true, force: true });
});



describe("per-target Recon cache", () => {
	it("defaults to a one-hour TTL", () => {
		expect(DEFAULT_CACHE_TTL_MS).toBe(3_600_000);
	});

	it("keys entries by target identity and every Recon-affecting option", () => {
		const config = makeConfig();
		const base = resolveReconCacheFile(config, cacheOf(config), "host:10.0.0.5");
		expect(base.filePath).toBe(join(resolveTargetCacheDir(dir, "10.0.0.5"), "recon", `${base.key.slice(0, 16)}.json`));
		expect(resolveReconCacheFile(config, cacheOf(config), "url:http://10.0.0.5:8080/").filePath).toStartWith(join(resolveTargetCacheDir(dir, "10.0.0.5"), "recon"));
		expect(resolveReconCacheFile(config, cacheOf(config), "url:").filePath).toStartWith(resolveTargetCacheDir(dir, ""));
		const variants: ScanConfig[] = [
			makeConfig({ nmap: { mode: "custom", ports: "22" } }),
			makeConfig({ noFuzz: true }),
			makeConfig({ wordlistPath: "/tmp/w.txt" }),
			makeConfig({ headers: { Authorization: "Bearer x" } }),
			makeConfig({ cookies: ["sid=1"] }),
			makeConfig({ cache: { dir, ttlMs: 60_000, toolVersion: "2.0.0" } }),
		];
		for (const variant of variants) expect(resolveReconCacheFile(variant, cacheOf(variant), "host:10.0.0.5").key).not.toBe(base.key);
		const reordered = makeConfig({ headers: { "X-B": "2", "x-a": "1" } });
		const same = makeConfig({ headers: { "X-A": "1", "x-b": "2" } });
		expect(resolveReconCacheFile(reordered, cacheOf(reordered), "h").key).toBe(resolveReconCacheFile(same, cacheOf(same), "h").key);
	});

	it("saves complete results, replays fresh entries, and deletes expired ones", async () => {
		const config = makeConfig();
		const logs: string[] = [];
		const log = (_stage: string, message: string) => logs.push(message);
		let runs = 0;
		const run = () => {
			runs++;
			return Promise.resolve({ services: [SERVICE], endpoints: [], warnings: ["ffuf binary not found; skipping"] });
		};

		expect(await withReconCache(config, "host:10.0.0.5", log, run, () => NOW)).toEqual({ services: [SERVICE], endpoints: [], warnings: ["ffuf binary not found; skipping"], cached: false });
		const hit = await withReconCache(config, "host:10.0.0.5", log, run, () => NOW + 30_000);
		expect(hit).toEqual({ services: [SERVICE], endpoints: [], warnings: [], cached: true });
		expect(runs).toBe(1);
		expect(logs[0]).toStartWith("Recon cache saved for host:10.0.0.5: ");
		expect(logs[1]).toStartWith("Recon cache hit for host:10.0.0.5: services=1, endpoints=0, age=30.0s");

		const expired = await withReconCache(config, "host:10.0.0.5", log, run, () => NOW + 60_001);
		expect(expired.cached).toBe(false);
		expect(runs).toBe(2);
		expect(logs[2]).toStartWith("Recon cache expired or invalid for host:10.0.0.5; deleted ");
	});

	it("never caches partial results and bypasses the cache when disabled", async () => {
		const logs: string[] = [];
		const partial = await withReconCache(makeConfig(), "host:10.0.0.5", (_s, m) => logs.push(m), () => Promise.resolve({ services: [SERVICE], endpoints: [], warnings: ["nmap timed out after 10ms for 10.0.0.5", "katana exited with code 1: err"] }));
		expect(partial.cached).toBe(false);
		expect(logs).toEqual(["skipped Recon cache save for host:10.0.0.5 (2 timeout/failure warning(s))"]);
		expect(await readdir(dir)).toEqual([]);

		const disabled = await withReconCache(makeConfig({ cache: undefined }), "host:10.0.0.5", () => undefined, () => Promise.resolve({ services: [], endpoints: [], warnings: [] }));
		expect(disabled.cached).toBe(false);
		expect(await readdir(dir)).toEqual([]);
	});

	it("prunes expired items across target directories and removes emptied ones", async () => {
		const config = makeConfig();
		await withReconCache(config, "host:10.0.0.5", () => undefined, () => Promise.resolve({ services: [SERVICE], endpoints: [], warnings: [] }), () => NOW);
		await withReconCache(config, "host:10.0.0.6", () => undefined, () => Promise.resolve({ services: [SERVICE], endpoints: [], warnings: [] }), () => NOW - 120_000);
		await writeFile(join(dir, "legacy-flat.json"), "{}");
		const freshDir = resolveTargetCacheDir(dir, "10.0.0.5");
		await writeFile(join(freshDir, "recon", "corrupt.json"), "{");
		await writeFile(join(freshDir, "recon", "tool.json"), JSON.stringify({ toolVersion: "0.9.0", createdAt: new Date(NOW).toISOString() }));

		expect(await pruneReconCache(cacheOf(config), NOW + 1_000)).toBe(4);
		expect((await readdir(dir)).sort()).toEqual([freshDir.slice(dir.length + 1)]);
		expect((await readdir(join(freshDir, "recon")))).toHaveLength(1);
		expect(JSON.parse(await Bun.file(join(freshDir, "meta.json")).text())).toEqual({ target: "10.0.0.5", updatedAt: new Date(NOW).toISOString() });
		expect(await pruneReconCache({ dir: join(dir, "missing"), ttlMs: 1, toolVersion: "1.0.0" })).toBe(0);
	});
});
