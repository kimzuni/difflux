import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildKatanaSeeds,
	discoverHttpBaseUrls,
	extractSubdirFuzzTargets,
	runCidrReconStage,
	runReconStage,
} from "@/orchestrator/index.ts";
import {
	type EndpointNode,
	type ScanConfig,
	type ServiceNode,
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
	it("discovers in-scope HTTP/HTTPS base URLs from nmap services and filters out-of-scope entries", () => {
		const services: ServiceNode[] = [
			{ host: "app.local", port: 22, protocol: "tcp", service: "ssh", isHttp: false, technologies: [] },
			{ host: "app.local", port: 80, protocol: "tcp", service: "http", isHttp: true, scheme: "http", technologies: [] },
			{ host: "app.local", port: 8080, protocol: "tcp", service: "http", isHttp: true, technologies: [] },
			{ host: "app.local", port: 443, protocol: "tcp", service: "https", isHttp: true, scheme: "https", technologies: [] },
			{ host: "evil.external", port: 80, protocol: "tcp", service: "http", isHttp: true, scheme: "http", technologies: [] },
		];

		const urls = discoverHttpBaseUrls(new URL("http://app.local/"), services, SCOPE);
		expect(urls).toEqual([
			"http://app.local/",
			"http://app.local:8080/",
			"https://app.local/",
		]);
	});

	it("builds bounded katana seeds from base URLs, ffuf endpoints, and in-scope redirects", () => {
		const endpoints: EndpointNode[] = [
			{
				id: "GET:http://app.local/admin",
				url: "http://app.local/admin",
				method: "GET",
				path: "/admin",
				queryParams: [],
				formFields: [],
				headers: { location: "/admin/login" },
				authRequired: false,
				attackSurfaceScore: 0,
				tags: [],
				source: "ffuf",
			},
			{
				id: "GET:http://app.local/redir-out",
				url: "http://app.local/redir-out",
				method: "GET",
				path: "/redir-out",
				queryParams: [],
				formFields: [],
				headers: { location: "https://evil.example.com/steal" },
				authRequired: false,
				attackSurfaceScore: 0,
				tags: [],
				source: "ffuf",
			},
			{
				id: "GET:https://evil.example.com/bad",
				url: "https://evil.example.com/bad",
				method: "GET",
				path: "/bad",
				queryParams: [],
				formFields: [],
				headers: {},
				authRequired: false,
				attackSurfaceScore: 0,
				tags: [],
				source: "ffuf",
			},
		];

		const seeds = buildKatanaSeeds(["http://app.local/"], endpoints, SCOPE, 10);
		expect(seeds).toEqual([
			"http://app.local/",
			"http://app.local/admin",
			"http://app.local/admin/login",
			"http://app.local/redir-out",
		]);
		expect(buildKatanaSeeds(["http://app.local/"], endpoints, SCOPE, 2)).toEqual([
			"http://app.local/",
			"http://app.local/admin",
		]);

		expect(extractSubdirFuzzTargets(["http://app.local/"], [
			{ ...endpoints[0]!, url: "http://app.local/secret", path: "/secret", headers: { location: "/secret/" }, statusCode: 301 },
			{ ...endpoints[0]!, url: "http://app.local/index.php", path: "/index.php", headers: {}, statusCode: 200 },
			{ ...endpoints[1]!, statusCode: 301 },
			{ ...endpoints[2]!, statusCode: 200 },
		], SCOPE, 2)).toEqual(["http://app.local/secret/"]);
	});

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
});
