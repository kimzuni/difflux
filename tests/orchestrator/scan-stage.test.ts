import {
	mkdtemp,
	rm,
} from "node:fs/promises";
import {
	tmpdir,
} from "node:os";
import {
	join,
} from "node:path";

import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	deduplicateFindings,
	resolveFindingOwner,
	runCachedNucleiItems,
	runScanStage,
} from "@/orchestrator/index.ts";
import {
	type AttackSurfaceGraph,
	type ScanConfig,
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	createItemCache,
} from "@/utils/index.ts";



const TEMPLATES_DIR_ARGS = ["nuclei", "-ut", "-silent"];



function finding(endpointUrl: string, title = "t"): VulnerabilityFinding {
	return { id: title, title, severity: "low", status: "Confirmed", category: "nuclei", endpointUrl, description: "d", source: "nuclei", detectedAt: 1797033600000 };
}

function nucleiLine(templateId: string, matchedAt: string): string {
	return JSON.stringify({ "template-id": templateId, "info": { name: templateId, severity: "low", tags: [] }, "host": matchedAt, "matched-at": matchedAt, "timestamp": "2026-12-12T00:00:00.000Z" });
}

function makeConfig(dir: string): ScanConfig {
	return {
		target: "http://app.local/",
		scope: { rawTarget: "app.local", allowedHosts: ["app.local"], allowedCidrs: [], allowedPorts: [], allowSubdomains: false },
		noAi: true,
		outputDir: dir,
		cookies: [],
		headers: {},
		concurrency: 1,
		timeoutMs: 1_000,
		cache: { dir, ttlMs: 60_000, toolVersion: "test" },
	};
}

const GRAPH: AttackSurfaceGraph = {
	target: "http://app.local/",
	generatedAt: 1797033600000,
	technologies: [],
	authContexts: [],
	services: [
		{ host: "app.local", port: 80, protocol: "tcp", service: "http", isHttp: true, scheme: "http", technologies: [] },
		{ host: "app.local", port: 22, protocol: "tcp", service: "ssh", isHttp: false, technologies: [] },
	],
	endpoints: [{ id: "GET:http://app.local/search", url: "http://app.local/search?q=1", method: "GET", path: "/search", queryParams: ["q"], formFields: [], headers: {}, authRequired: false, attackSurfaceScore: 0, tags: [], source: "katana" }],
};



describe("Scan stage nuclei item cache", () => {
	it("attributes findings to the most specific item and deduplicates repeats", () => {
		const items = [{ target: "http://app.local/" }, { target: "http://app.local/app/" }, { target: "other.local:22" }];
		expect(resolveFindingOwner("http://app.local/app/x", items)).toBe(items[1]);
		expect(resolveFindingOwner("other.local:22", items)).toBe(items[2]);
		expect(resolveFindingOwner("https://other.local/", items)).toBe(items[2]);
		expect(resolveFindingOwner("https://unknown/", items)).toBe(items[0]);
		expect(resolveFindingOwner("x", [])).toBeUndefined();
		expect(deduplicateFindings([finding("a"), finding("a"), finding("b")])).toHaveLength(2);
	});

	it("scans only uncached items and skips saving partial runs", async () => {
		const dir = await mkdtemp(join(tmpdir(), "difflux-scan-cache-"));
		const cache = createItemCache({ dir, ttlMs: 60_000, toolVersion: "test" });
		const logs: string[] = [];
		const log = (_s: string, m: string) => logs.push(m);
		const scanned: string[][] = [];
		const items = [{ target: "http://a.local/", key: "a" }, { target: "http://b.local/", key: "b" }];
		try {
			await runCachedNucleiItems(cache, "HTTP", [items[0]!], (missed) => {
				scanned.push(missed.map((m) => m.target));
				return Promise.resolve({ findings: [finding("http://a.local/x")], tags: [], warnings: [] });
			}, log);
			const second = await runCachedNucleiItems(cache, "HTTP", items, (missed) => {
				scanned.push(missed.map((m) => m.target));
				return Promise.resolve({ findings: [], tags: [], warnings: ["nuclei timed out after 1ms for b"] });
			}, log);
			expect(second.findings.map((f) => f.endpointUrl)).toEqual(["http://a.local/x"]);
			expect(logs).toContain("nuclei HTTP cache: hits=1, scanning=1");
			expect(logs).toContain("skipped nuclei HTTP cache save (1 timeout/failure warning(s))");
			const third = await runCachedNucleiItems(cache, "HTTP", items, (missed) => {
				scanned.push(missed.map((m) => m.target));
				return Promise.resolve({ findings: [], tags: [], warnings: [] });
			}, log);
			expect(third.findings).toHaveLength(1);
			expect(scanned).toEqual([["http://a.local/"], ["http://b.local/"], ["http://b.local/"]]);
			expect((await runCachedNucleiItems(cache, "HTTP", items, () => Promise.reject(new Error("must not run")), log)).warnings).toEqual([]);
		} finally {
			await rm(dir, { recursive: true, force: true });
		}
	});

	it("replays HTTP, network/ssl, and DAST nuclei items on a repeated Scan stage", async () => {
		const dir = await mkdtemp(join(tmpdir(), "difflux-scan-stage-"));
		const commands: string[][] = [];
		const runCmd = (cmd: string[]) => {
			commands.push(cmd);
			if (cmd.join(" ") === TEMPLATES_DIR_ARGS.join(" ")) return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
			const target = cmd[cmd.lastIndexOf("-u") + 1] ?? "";
			return Promise.resolve({ exitCode: 0, stdout: nucleiLine(cmd.includes("-dast") ? "dast-x" : "tpl", target), stderr: "", timedOut: false });
		};
		const ctx = { config: makeConfig(dir), targetUrl: new URL("http://app.local/"), scannerTimeoutMs: 1_000, runCmd, log: () => undefined, warnings: [] as string[] };
		try {
			const first = await runScanStage(GRAPH, ctx);
			const firstScans = commands.filter((cmd) => cmd[0] === "nuclei" && !cmd.includes("-ut"));
			expect(firstScans).toHaveLength(3);
			commands.length = 0;
			const replay = await runScanStage(GRAPH, ctx);
			expect(commands).toEqual([]);
			expect(replay.map((f) => f.endpointUrl).sort()).toEqual(first.map((f) => f.endpointUrl).sort());

			const disabled = await runScanStage({ ...GRAPH, services: [], endpoints: [] }, { ...ctx, targetUrl: undefined, config: { ...makeConfig(dir), cache: undefined } });
			expect(disabled).toEqual([]);
		} finally {
			await rm(dir, { recursive: true, force: true });
		}
	});

	it("routes nuclei default-login tags only when probe policy is relaxed (--no-probe-policy)", async () => {
		const dir = await mkdtemp(join(tmpdir(), "difflux-default-login-"));
		const run = async (relaxPolicy: boolean): Promise<string[][]> => {
			const commands: string[][] = [];
			const runCmd = (cmd: string[]) => {
				commands.push(cmd);
				return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
			};
			const config = { ...makeConfig(dir), cache: undefined, scope: { ...makeConfig(dir).scope, relaxPolicy } };
			await runScanStage(GRAPH, { config, targetUrl: new URL("http://app.local/"), scannerTimeoutMs: 1_000, runCmd, log: () => undefined, warnings: [] });
			return commands.filter((cmd) => cmd[0] === "nuclei" && !cmd.includes("-ut") && !cmd.includes("-dast"));
		};
		try {
			const relaxedTags = (await run(true)).flatMap((cmd) => cmd[cmd.indexOf("-tags") + 1]?.split(",") ?? []);
			expect(relaxedTags).toContain("default-login");
			expect(relaxedTags).toContain("default-logins");
			const defaultTags = (await run(false)).flatMap((cmd) => cmd[cmd.indexOf("-tags") + 1]?.split(",") ?? []);
			expect(defaultTags).not.toContain("default-login");
			expect(defaultTags).not.toContain("default-logins");
		} finally {
			await rm(dir, { recursive: true, force: true });
		}
	});
});
