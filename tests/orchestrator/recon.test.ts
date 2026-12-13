import {
	mkdtemp,
	readdir,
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
	discoverScanTargetHosts,
	runCidrReconStage,
	runReconStage,
} from "@/orchestrator/index.ts";
import {
	type ScanConfig,
	type TargetScope,
} from "@/types/index.ts";



const SCOPE: TargetScope = {
	rawTarget: "http://app.local",
	allowedHosts: ["app.local"],
	allowedCidrs: [],
	allowedPorts: [],
	allowSubdomains: false,
};

function makeConfig(overrides: Partial<ScanConfig> = {}): ScanConfig {
	return {
		target: "http://app.local/",
		scope: SCOPE,
		noAi: true,
		outputDir: "./out",
		cookies: [],
		headers: {},
		concurrency: 2,
		timeoutMs: 5_000,
		...overrides,
	};
}



describe("recon stage (nmap -> ffuf -> katana)", () => {
	it("chains nmap -> ffuf -> katana seeds and merges discovered endpoints", async () => {
		const callOrder: string[] = [];
		let katanaArgs: string[] = [];

		const res = await runReconStage(new URL("http://app.local/"), makeConfig(), 30_000, {
			whichFn: () => "/usr/local/bin/ffuf",
			fileExistsFn: () => Promise.resolve(true),
			runCmd: async (cmd) => {
				callOrder.push(cmd[0] ?? "");
				if (cmd[0] === "nmap") {
					return {
						exitCode: 0,
						stdout: `<nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/><hostnames><hostname name="app.local"/></hostnames><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx"/></port></ports></host></nmaprun>`,
						stderr: "",
						timedOut: false,
					};
				}
				if (cmd[0] === "ffuf") {
					const outFile = cmd[cmd.indexOf("-o") + 1] ?? "";
					const targetU = cmd[cmd.indexOf("-u") + 1] ?? "";
					const results = targetU.includes("/portal/")
						? [{ url: "http://app.local/portal/login.php", status: 200, length: 300, redirectlocation: "" }]
						: [{ url: "http://app.local/portal", status: 200, length: 500, redirectlocation: "" }];
					await Bun.write(outFile, JSON.stringify({ results }));
					return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
				}
				if (cmd[0] === "katana") {
					katanaArgs = cmd;
					return {
						exitCode: 0,
						stdout: [
							JSON.stringify({
								request: { method: "GET", endpoint: "http://app.local/portal/search?q=1" },
								response: { status_code: 200 },
							}),
							JSON.stringify({
								request: { method: "GET", endpoint: "http://tomcat.apache.org/" },
								response: { status_code: 200 },
							}),
						].join("\n"),
						stderr: "",
						timedOut: false,
					};
				}
				return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
			},
		});

		expect(callOrder).toEqual(["nmap", "ffuf", "ffuf", "katana"]);
		expect(katanaArgs).toContain("http://app.local/");
		expect(katanaArgs).toContain("http://app.local/portal");
		expect(katanaArgs).toContain("http://app.local/portal/login.php");
		expect(res.services).toHaveLength(1);
		expect(res.endpoints.map((e) => e.source)).toEqual(["ffuf", "ffuf", "katana"]);
	});

	it("skips ffuf cleanly when --no-fuzz is enabled or when ffuf returns zero paths", async () => {
		const callsNoFuzz: string[] = [];
		const noFuzzRes = await runReconStage(
			new URL("http://app.local/"),
			makeConfig({ noFuzz: true, nmap: { mode: "skip" } }),
			30_000,
			{
				runCmd: (cmd) => {
					callsNoFuzz.push(cmd[0] ?? "");
					return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
				},
			},
		);
		expect(callsNoFuzz).toEqual(["katana"]);
		expect(noFuzzRes.endpoints).toEqual([]);

		let katanaZeroArgs: string[] = [];
		const zeroPathsRes = await runReconStage(
			new URL("http://app.local/"),
			makeConfig({ nmap: { mode: "skip" } }),
			30_000,
			{
				whichFn: () => "/usr/local/bin/ffuf",
				fileExistsFn: () => Promise.resolve(true),
				runCmd: async (cmd) => {
					if (cmd[0] === "ffuf") {
						const outFile = cmd[cmd.indexOf("-o") + 1] ?? "";
						await Bun.write(outFile, JSON.stringify({ results: [] }));
						return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
					}
					katanaZeroArgs = cmd;
					return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
				},
			},
		);
		expect(katanaZeroArgs).toEqual(["katana", "-jsonl", "-silent", "-u", "http://app.local/"]);
		expect(zeroPathsRes.warnings).toEqual([]);
	});

	it("discovers alive hosts in a CIDR subnet, skips portless hosts, and crawls only active HTTP services", async () => {
		const logs: string[] = [];
		const katanaTargets: string[] = [];
		const discoveredHostBatches: string[][] = [];
		const cidrScope: TargetScope = {
			rawTarget: "192.168.56.0/24",
			allowedHosts: [],
			allowedCidrs: ["192.168.56.0/24"],
			allowedPorts: [],
			allowSubdomains: false,
		};

		const res = await runCidrReconStage(
			"192.168.56.0/24",
			makeConfig({ target: "192.168.56.0/24", targetCidr: "192.168.56.0/24", scope: cidrScope, noFuzz: true }),
			30_000,
			{
				localIps: new Set(["192.168.56.1"]),
				onHostsDiscovered: (hosts) => discoveredHostBatches.push(hosts),
				debugLog: (stage, message) => logs.push(`[${stage}] ${message}`),
				runCmd: (cmd) => {
					if (cmd[0] === "nmap" && cmd.includes("-sn")) {
						return Promise.resolve({
							exitCode: 0,
							stdout: `<nmaprun>
								<host><status state="up"/><address addr="192.168.56.1" addrtype="ipv4"/></host>
								<host><status state="up"/><address addr="192.168.56.100" addrtype="ipv4"/></host>
								<host><status state="up"/><address addr="192.168.56.114" addrtype="ipv4"/></host>
								<host><status state="up"/><address addr="192.168.56.115" addrtype="ipv4"/></host>
							</nmaprun>`,
							stderr: "",
							timedOut: false,
						});
					}
					if (cmd[0] === "nmap") {
						const host = cmd[cmd.length - 1];
						if (host === "192.168.56.100") {
							return Promise.resolve({
								exitCode: 0,
								stdout: `<nmaprun><host><address addr="192.168.56.100" addrtype="ipv4"/><ports/></host></nmaprun>`,
								stderr: "",
								timedOut: false,
							});
						}
						if (host === "192.168.56.114") {
							return Promise.resolve({
								exitCode: 0,
								stdout: `<nmaprun><host><address addr="192.168.56.114" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache"/></port></ports></host></nmaprun>`,
								stderr: "",
								timedOut: false,
							});
						}
						return Promise.resolve({
							exitCode: 0,
							stdout: `<nmaprun><host><address addr="192.168.56.115" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH"/></port></ports></host></nmaprun>`,
							stderr: "",
							timedOut: false,
						});
					}
					if (cmd[0] === "katana") {
						katanaTargets.push(...cmd.filter((arg) => arg.startsWith("http")));
						return Promise.resolve({
							exitCode: 0,
							stdout: JSON.stringify({
								request: { method: "GET", endpoint: "http://192.168.56.114/secret?s=1" },
								response: { status_code: 200 },
							}),
							stderr: "",
							timedOut: false,
						});
					}
					return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
				},
			},
		);

		expect(discoveredHostBatches).toEqual([["192.168.56.100", "192.168.56.114", "192.168.56.115"]]);
		expect(res.activeHosts).toEqual(["192.168.56.114", "192.168.56.115"]);
		expect(res.skippedHosts).toEqual(["192.168.56.100"]);
		expect(res.services).toHaveLength(2);
		expect(katanaTargets).toEqual(["http://192.168.56.114/"]);
		expect(logs.some((l) => l.includes("skipped host 192.168.56.100 (0 open ports)"))).toBe(true);
		expect(logs).toContain("[Recon] Running nmap: nmap -sn -oX - 192.168.56.0/24");
		expect(logs.some((l) => l.startsWith("[Recon] nmap host discovery completed for 192.168.56.0/24: alive=3: 192.168.56.100, 192.168.56.114, 192.168.56.115, excludedLocal=1"))).toBe(true);
		expect(logs).toContain("[Recon] nmap completed for 192.168.56.114: services=1");
		expect(logs.some((l) => l.startsWith("[Recon] Running katana: katana -jsonl -silent -u "))).toBe(true);
		expect(logs.some((l) => l.startsWith("[Recon] katana completed for "))).toBe(true);
	});

	it("caches Recon per CIDR host and per URL target, replaying cached hosts without per-host scanners", async () => {
		const dir = await mkdtemp(join(tmpdir(), "difflux-recon-cache-"));
		const cidrScope: TargetScope = { rawTarget: "10.9.0.0/24", allowedHosts: [], allowedCidrs: ["10.9.0.0/24"], allowedPorts: [], allowSubdomains: false };
		const config = makeConfig({ target: "10.9.0.0/24", targetCidr: "10.9.0.0/24", scope: cidrScope, noFuzz: true, cache: { dir, ttlMs: 60_000, toolVersion: "test" } });
		const commands: string[][] = [];
		const runCmd = (cmd: string[]) => {
			commands.push(cmd);
			if (cmd.includes("-sn")) {
				return Promise.resolve({ exitCode: 0, stdout: `<nmaprun><host><status state="up"/><address addr="10.9.0.5" addrtype="ipv4"/></host><host><status state="up"/><address addr="10.9.0.6" addrtype="ipv4"/></host></nmaprun>`, stderr: "", timedOut: false });
			}
			if (cmd[0] === "nmap" && cmd.at(-1) === "10.9.0.5") {
				return Promise.resolve({ exitCode: 0, stdout: `<nmaprun><host><address addr="10.9.0.5" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port></ports></host></nmaprun>`, stderr: "", timedOut: false });
			}
			return Promise.resolve({ exitCode: 0, stdout: "<nmaprun/>", stderr: "", timedOut: false });
		};
		try {
			const first = await runCidrReconStage("10.9.0.0/24", config, 30_000, { localIps: new Set(), runCmd });
			expect(first.cachedTargets).toBe(0);
			const files = (await readdir(dir)).sort();
			expect(files).toHaveLength(2);
			expect(files.every((name) => /^[0-9a-f]{16}$/.test(name))).toBe(true);
			const metaTargets = await Promise.all(files.map(async (name) => (JSON.parse(await Bun.file(join(dir, name, "meta.json")).text()) as { target: string }).target));
			expect(metaTargets.sort()).toEqual(["10.9.0.5", "10.9.0.6"]);
			expect((await readdir(join(dir, files[0] ?? "", "recon")))[0]).toMatch(/^[0-9a-f]{16}\.json$/);

			commands.length = 0;
			const logs: string[] = [];
			const second = await runCidrReconStage("10.9.0.0/24", config, 30_000, { localIps: new Set(), runCmd, debugLog: (_stage, message) => logs.push(message) });
			expect(commands).toEqual([["nmap", "-sn", "-oX", "-", "10.9.0.0/24"]]);
			expect(second.cachedTargets).toBe(2);
			expect(second.services).toEqual(first.services);
			expect(second.skippedHosts).toEqual(["10.9.0.6"]);
			expect(logs.some((l) => l.startsWith("Recon cache hit for host:10.9.0.5: services=1, endpoints=0"))).toBe(true);
			expect(logs.some((l) => l.includes("cachedHosts=2"))).toBe(true);

			const urlConfig = makeConfig({ noFuzz: true, nmap: { mode: "skip" }, cache: { dir, ttlMs: 60_000, toolVersion: "test" } });
			commands.length = 0;
			expect((await runReconStage(new URL("http://app.local/"), urlConfig, 30_000, { runCmd })).cachedTargets).toBe(0);
			const replay = await runReconStage(new URL("http://app.local/"), urlConfig, 30_000, { runCmd });
			expect(replay.cachedTargets).toBe(1);
			expect(commands.filter((cmd) => cmd[0] === "katana")).toHaveLength(1);
		} finally {
			await rm(dir, { recursive: true, force: true });
		}
	});

	it("discoverScanTargetHosts lists CIDR alive hosts and passes a single non-CIDR target through unchanged", async () => {
		const cidrScope: TargetScope = {
			rawTarget: "192.168.56.0/24",
			allowedHosts: [],
			allowedCidrs: ["192.168.56.0/24"],
			allowedPorts: [],
			allowSubdomains: false,
		};
		const discovered: string[][] = [];
		const cidrRes = await discoverScanTargetHosts(
			makeConfig({ target: "192.168.56.0/24", targetCidr: "192.168.56.0/24", scope: cidrScope }),
			30_000,
			{
				localIps: new Set(["192.168.56.1"]),
				onHostsStart: () => discovered.push([]),
				onHostsDiscovered: (hosts) => discovered.push(hosts),
				runCmd: (cmd) => {
					expect(cmd).toContain("-sn");
					return Promise.resolve({
						exitCode: 0,
						stdout: `<nmaprun>
							<host><status state="up"/><address addr="192.168.56.1" addrtype="ipv4"/></host>
							<host><status state="up"/><address addr="192.168.56.114" addrtype="ipv4"/></host>
						</nmaprun>`,
						stderr: "",
						timedOut: false,
					});
				},
			},
		);
		expect(cidrRes.hosts).toEqual(["192.168.56.114"]);
		expect(cidrRes.warnings).toEqual([]);
		expect(discovered).toEqual([[], ["192.168.56.114"]]);

		let ran = false;
		const urlRes = await discoverScanTargetHosts(makeConfig({ target: "app.local:8080" }), undefined, {
			runCmd: () => {
				ran = true;
				return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
			},
		});
		expect(urlRes.hosts).toEqual(["app.local:8080"]);
		expect(ran).toBe(false);
	});
});
