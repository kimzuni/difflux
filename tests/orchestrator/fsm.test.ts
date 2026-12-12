import {
	rm,
} from "node:fs/promises";
import {
	tmpdir,
} from "node:os";
import {
	join,
} from "node:path";

import {
	afterAll,
	beforeAll,
	describe,
	expect,
	it,
} from "bun:test";

import {
	runScanPipeline,
	type ScanMetrics,
} from "@/orchestrator/index.ts";
import {
	type ScanConfig,
} from "@/types/index.ts";
import {
	type SubprocessRunner,
} from "@/utils/index.ts";



const TEMP_OUT = join(tmpdir(), `difflux-fsm-test-${Date.now()}`);

let server: ReturnType<typeof Bun.serve>;
let baseUrl: string;
let baseConfig: ScanConfig;



beforeAll(() => {
	server = Bun.serve({
		hostname: "127.0.0.1",
		port: 0,
		fetch(req) {
			const url = new URL(req.url);

			if (url.pathname === "/search") {
				const q = url.searchParams.get("q") ?? "";
				return new Response(`<html><body><p>Query: ${q}</p></body></html>`, {
					status: 200,
					headers: { "Content-Type": "text/html" },
				});
			}

			if (url.pathname === "/auth/token" && req.method === "POST") {
				return new Response(JSON.stringify({ token: "fsm_tok_1" }), {
					status: 200,
					headers: { "Content-Type": "application/json" },
				});
			}

			if (url.pathname === "/api/admin") {
				if (req.headers.get("authorization") === "Bearer fsm_tok_1") {
					return new Response(JSON.stringify({ status: "ADMIN_OK" }), {
						status: 200,
						headers: { "Content-Type": "application/json" },
					});
				}
				return new Response(JSON.stringify({ error: "forbidden" }), { status: 403 });
			}

			if (url.pathname === "/definitely-missing-page") {
				return new Response(
					"<html><body><h1>404 Not Found</h1><p>The requested URL /definitely-missing-page was not found on this server.</p></body></html>",
					{ status: 404, headers: { "Content-Type": "text/html" } },
				);
			}

			return new Response("OK", { status: 200 });
		},
	});

	baseUrl = `http://127.0.0.1:${server.port}`;
	baseConfig = {
		target: baseUrl,
		scope: {
			rawTarget: baseUrl,
			allowedHosts: ["127.0.0.1"],
			allowedCidrs: ["127.0.0.1/32"],
			allowedPorts: [server.port!],
			allowSubdomains: false,
		},
		noAi: true,
		noFuzz: true,
		outputDir: TEMP_OUT,
		cookies: [],
		headers: {},
		concurrency: 3,
		timeoutMs: 5000,
	};
});

afterAll(async () => {
	await server.stop(true);
	await rm(TEMP_OUT, { recursive: true, force: true });
});

function createMockSubprocessRunner(): SubprocessRunner {
	return (cmd) => {
		const bin = cmd[0];
		if (bin === "nmap") {
			const xml = `<?xml version="1.0"?><nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="${server.port}"><state state="open"/><service name="http" product="nginx"/></port></ports></host></nmaprun>`;
			return Promise.resolve({ exitCode: 0, stdout: xml, stderr: "", timedOut: false });
		}
		if (bin === "katana") {
			const jsonl = JSON.stringify({
				request: { method: "GET", endpoint: `${baseUrl}/search?q=hello` },
				response: { status_code: 200, headers: { "content-type": "text/html" } },
			});
			return Promise.resolve({ exitCode: 0, stdout: jsonl, stderr: "", timedOut: false });
		}
		if (bin === "nuclei" && cmd.includes("-validate")) {
			return Promise.resolve({ exitCode: 0, stdout: "ok", stderr: "", timedOut: false });
		}
		return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
	};
}



describe("FSM scan orchestrator", () => {
	it("runs Recon -> Graph -> Scan -> Verify -> Compile -> Report in deterministic mode", async () => {
		const outDir = join(TEMP_OUT, "deterministic");
		const startedStages: string[] = [];
		const completedStages: string[] = [];
		const result = await runScanPipeline(
			{ ...baseConfig, outputDir: outDir },
			{
				runCmd: createMockSubprocessRunner(),
				onStageStart: (stage) => startedStages.push(stage),
				onStageComplete: (stage) => completedStages.push(stage),
			},
		);

		expect(startedStages).toEqual(["Recon", "Graph", "Scan", "Verify", "Compile"]);
		expect(completedStages).toEqual(["Recon", "Graph", "Scan", "Verify", "Compile"]);
		expect(result.metrics.mode).toBe("deterministic");
		expect(result.metrics.stages.map((s) => s.stage)).toEqual([
			"Recon",
			"Graph",
			"Scan",
			"Verify",
			"Compile",
			"Report",
		]);
		expect(result.metrics.counts.confirmed).toBeGreaterThanOrEqual(1);
		expect(result.compiledTemplates.length).toBeGreaterThanOrEqual(1);
		expect(await Bun.file(result.metricsPath).exists()).toBe(true);

		const savedMetrics = await Bun.file(result.metricsPath).json() as ScanMetrics;
		expect(savedMetrics.counts.compiledTemplates).toBe(result.compiledTemplates.length);

		const jsonReportPath = result.reportPaths.find((p) => p.endsWith("report.json"));
		expect(jsonReportPath).toBeDefined();
		const savedReport = await Bun.file(jsonReportPath!).json() as { metrics: ScanMetrics };
		expect(savedReport.metrics).toEqual(savedMetrics);
	});

	it("runs AI-hybrid mode, updates AuthContext, and records LLM token usage in metrics", async () => {
		const outDir = join(TEMP_OUT, "hybrid");
		const llmBody = JSON.stringify({
			choices: [
				{
					message: {
						content: JSON.stringify({
							hypotheses: [
								{
									title: "Token-to-Admin Verification",
									category: "auth",
									severity: "high",
									targetEndpoint: `${baseUrl}/api/admin`,
									rationale: "Check token exchange into admin endpoint.",
									steps: [
										{
											name: "get-token",
											method: "POST",
											url: `${baseUrl}/auth/token`,
											extract: [{ name: "authToken", from: "body", pattern: "\"token\":\"([^\"]+)\"" }],
										},
										{
											name: "call-admin",
											method: "GET",
											url: `${baseUrl}/api/admin`,
											headers: { Authorization: "Bearer {{authToken}}" },
										},
									],
									expectedIndicators: ["ADMIN_OK"],
								},
								{
									title: "Out-of-Scope Blocked Hypothesis",
									category: "ssrf",
									severity: "high",
									targetEndpoint: "https://evil.example.com/internal",
									rationale: "Should be blocked before HTTP execution.",
									steps: [{ name: "blocked", method: "GET", url: "https://evil.example.com/internal" }],
									expectedIndicators: [],
								},
							],
						}),
					},
				},
			],
			usage: { prompt_tokens: 100, completion_tokens: 50, total_tokens: 150 },
		});

		const result = await runScanPipeline(
			{
				...baseConfig,
				noAi: false,
				outputDir: outDir,
				llm: { baseUrl: "http://mock-llm.local", model: "mock-model" },
			},
			{
				runCmd: createMockSubprocessRunner(),
				llmFetchFn: () => Promise.resolve(new Response(llmBody, { status: 200 })),
			},
		);

		expect(result.metrics.mode).toBe("ai-hybrid");
		expect(result.metrics.llmUsage.totalTokens).toBe(150);
		expect(result.metrics.hypothesesProposed).toBe(2);
		expect(result.graph.authContexts).toHaveLength(1);
		expect(result.findings.some((f) => f.source === "ai-chain" && f.status === "Confirmed")).toBe(true);
	});

	it("invokes custom onReport hook and records template compilation errors as warnings", async () => {
		const outDir = join(TEMP_OUT, "custom-report");
		await Bun.write(join(outDir, "templates"), "blocker");

		let hookCalled = false;
		const result = await runScanPipeline(
			{ ...baseConfig, outputDir: outDir },
			{
				runCmd: createMockSubprocessRunner(),
				onReport: () => {
					hookCalled = true;
					return Promise.resolve(["custom-report.txt"]);
				},
			},
		);

		expect(hookCalled).toBe(true);
		expect(result.reportPaths).toEqual(["custom-report.txt"]);
		expect(result.warnings.some((w) => w.includes("Template compilation failed"))).toBe(true);
	});

	it("applies nmap port modes (skip, full, custom, top-ports) and scannerTimeoutMs during Recon and Scan", async () => {
		const recordedNmapCmds: string[][] = [];
		const recordedTimeouts: number[] = [];
		const mockRunner = (cmd: string[], timeoutMs?: number) => {
			if (timeoutMs !== undefined) {
				recordedTimeouts.push(timeoutMs);
			}
			if (cmd[0] === "nmap") {
				recordedNmapCmds.push(cmd);
				return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
			}
			return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
		};

		await runScanPipeline(
			{ ...baseConfig, outputDir: join(TEMP_OUT, "nmap-skip"), scannerTimeoutMs: 90_000, nmap: { mode: "skip" } },
			{ runCmd: mockRunner },
		);
		expect(recordedNmapCmds).toHaveLength(0);
		expect(recordedTimeouts.every((t) => t === 90_000)).toBe(true);

		await runScanPipeline({ ...baseConfig, outputDir: join(TEMP_OUT, "nmap-full"), nmap: { mode: "full" } }, { runCmd: mockRunner });
		expect(recordedNmapCmds[0]).toContain("-p");
		expect(recordedNmapCmds[0]).toContain("-");

		await runScanPipeline({ ...baseConfig, outputDir: join(TEMP_OUT, "nmap-custom"), nmap: { mode: "custom", ports: "80,8080" } }, { runCmd: mockRunner });
		expect(recordedNmapCmds[1]).toContain("-p");
		expect(recordedNmapCmds[1]).toContain("80,8080");

		await runScanPipeline({ ...baseConfig, outputDir: join(TEMP_OUT, "nmap-top"), nmap: { mode: "top-ports", topPorts: 100 } }, { runCmd: mockRunner });
		expect(recordedNmapCmds[2]).toContain("--top-ports");
		expect(recordedNmapCmds[2]).toContain("100");
	});

	it("chains ffuf -> katana seeds and deduplicates overlapping endpoints in AttackSurfaceGraph", async () => {
		let katanaCmd: string[] = [];
		const result = await runScanPipeline(
			{ ...baseConfig, noFuzz: false, outputDir: join(TEMP_OUT, "ffuf-chain"), nmap: { mode: "skip" } },
			{
				whichFn: () => "/usr/local/bin/ffuf",
				fileExistsFn: () => Promise.resolve(true),
				runCmd: async (cmd) => {
					if (cmd[0] === "ffuf") {
						const outFile = cmd[cmd.indexOf("-o") + 1] ?? "";
						await Bun.write(outFile, JSON.stringify({
							results: [
								{ url: `${baseUrl}/hidden`, status: 200, length: 120 },
								{ url: `${baseUrl}/search`, status: 200, length: 200 },
							],
						}));
						return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
					}
					if (cmd[0] === "katana") {
						katanaCmd = cmd;
						return {
							exitCode: 0,
							stdout: JSON.stringify({
								request: { method: "GET", endpoint: `${baseUrl}/search?q=seed` },
								response: { status_code: 200 },
							}),
							stderr: "",
							timedOut: false,
						};
					}
					return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
				},
			},
		);

		expect(katanaCmd).toContain(`${baseUrl}/`);
		expect(katanaCmd).toContain(`${baseUrl}/hidden`);
		expect(katanaCmd).toContain(`${baseUrl}/search`);
		expect(result.graph.endpoints.filter((e) => e.path === "/search")).toHaveLength(1);
		expect(result.graph.endpoints.find((e) => e.path === "/search")?.queryParams).toEqual(["q"]);
		expect(result.graph.endpoints.find((e) => e.path === "/hidden")?.source).toBe("ffuf");
	});

	it("eliminates plain 200 -> 404 Suspected false positives in report.md while merging ffuf-discovered paths", async () => {
		const outDir = join(TEMP_OUT, "mock-e2e-404-filter");
		const llmBody = JSON.stringify({
			choices: [
				{
					message: {
						content: JSON.stringify({
							hypotheses: [
								{
									title: "Nonexistent Path Probe",
									category: "misconfig",
									severity: "low",
									targetEndpoint: `${baseUrl}/`,
									rationale: "Check missing path response.",
									steps: [{ name: "missing-path", method: "GET", url: `${baseUrl}/definitely-missing-page` }],
									expectedIndicators: [],
								},
							],
						}),
					},
				},
			],
			usage: { prompt_tokens: 40, completion_tokens: 30, total_tokens: 70 },
		});

		const result = await runScanPipeline(
			{
				...baseConfig,
				noAi: false,
				noFuzz: false,
				outputDir: outDir,
				nmap: { mode: "skip" },
				llm: { baseUrl: "http://mock-llm.local", model: "mock-model" },
			},
			{
				whichFn: () => "/usr/local/bin/ffuf",
				fileExistsFn: () => Promise.resolve(true),
				llmFetchFn: () => Promise.resolve(new Response(llmBody, { status: 200 })),
				runCmd: async (cmd) => {
					if (cmd[0] === "ffuf") {
						const outFile = cmd[cmd.indexOf("-o") + 1] ?? "";
						await Bun.write(outFile, JSON.stringify({
							results: [{ url: `${baseUrl}/search`, status: 200, length: 80 }],
						}));
						return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
					}
					if (cmd[0] === "katana") {
						return {
							exitCode: 0,
							stdout: JSON.stringify({
								request: { method: "GET", endpoint: `${baseUrl}/search?q=hello` },
								response: { status_code: 200 },
							}),
							stderr: "",
							timedOut: false,
						};
					}
					return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
				},
			},
		);

		const reportMd = await Bun.file(join(outDir, "report.md")).text();
		expect(result.metrics.counts.suspected).toBe(0);
		expect(result.metrics.counts.falsePositivesFiltered).toBeGreaterThanOrEqual(1);
		expect(reportMd).not.toContain("Nonexistent Path Probe");
		expect(result.graph.endpoints.some((e) => e.path === "/search")).toBe(true);
	});

	it("scans non-HTTP services with nuclei network/ssl templates and merges findings into report outputs", async () => {
		const outDir = join(TEMP_OUT, "non-http-nuclei");
		const nucleiCmds: string[][] = [];

		const result = await runScanPipeline(
			{ ...baseConfig, outputDir: outDir },
			{
				runCmd: (cmd) => {
					if (cmd[0] === "nmap") {
						const xml = `<?xml version="1.0"?><nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="${server.port}"><state state="open"/><service name="http" product="nginx"/></port><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9p1"/></port></ports></host></nmaprun>`;
						return Promise.resolve({ exitCode: 0, stdout: xml, stderr: "", timedOut: false });
					}
					if (cmd[0] === "nuclei") {
						nucleiCmds.push(cmd);
						if (cmd.includes("network/")) {
							return Promise.resolve({
								exitCode: 0,
								stdout: JSON.stringify({
									"template-id": "ssh-weak-kex",
									"info": {
										name: "Weak SSH Key Exchange Algorithm",
										severity: "medium",
										tags: ["network", "ssh", "misconfig"],
									},
									"matched-at": "127.0.0.1:22",
								}),
								stderr: "",
								timedOut: false,
							});
						}
						if (cmd.includes("-dast")) {
							return Promise.resolve({
								exitCode: 0,
								stdout: JSON.stringify({
									"template-id": "dast-reflected-xss",
									"info": {
										name: "DAST Reflected XSS",
										severity: "high",
										tags: ["dast", "xss"],
									},
									"matched-at": `${baseUrl}/search?q=hello`,
								}),
								stderr: "",
								timedOut: false,
							});
						}
						if (!cmd.includes("-validate")) {
							return Promise.resolve({
								exitCode: 0,
								stdout: JSON.stringify({
									"template-id": "dast-reflected-xss",
									"info": {
										name: "DAST Reflected XSS",
										severity: "high",
										tags: ["dast", "xss"],
									},
									"matched-at": `${baseUrl}/search?q=hello`,
								}),
								stderr: "",
								timedOut: false,
							});
						}
					}
					if (cmd[0] === "katana") {
						return Promise.resolve({
							exitCode: 0,
							stdout: JSON.stringify({
								request: { method: "GET", endpoint: `${baseUrl}/search?q=hello` },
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

		const netCmd = nucleiCmds.find((c) => c.includes("network/"));
		expect(netCmd).toBeDefined();
		expect(netCmd).toContain("-nh");
		expect(netCmd).toContain("ssh");
		expect(netCmd).toContain("-duc");
		expect(netCmd).toContain("127.0.0.1:22");
		const dastCmd = nucleiCmds.find((c) => c.includes("-dast"));
		expect(dastCmd).toBeDefined();
		expect(dastCmd).toContain(`${baseUrl}/search?q=hello`);
		expect(result.findings.filter((f) => f.title === "DAST Reflected XSS")).toHaveLength(1);
		expect(result.findings.some((f) => f.endpointUrl === "127.0.0.1:22" && f.title === "Weak SSH Key Exchange Algorithm")).toBe(true);

		const reportMd = await Bun.file(join(outDir, "report.md")).text();
		const reportJson = await Bun.file(join(outDir, "report.json")).json() as { findings: { endpointUrl: string }[] };
		expect(reportMd).toContain("Weak SSH Key Exchange Algorithm");
		expect(reportMd).toContain("127.0.0.1:22");
		expect(reportJson.findings.some((f) => f.endpointUrl === "127.0.0.1:22")).toBe(true);
	});

	it("orchestrates CIDR multi-host scans, skips portless hosts, and generates unified host reports", async () => {
		const outDir = join(TEMP_OUT, "cidr-multi-host");
		const nucleiCmds: string[][] = [];
		const stageSummaries: string[] = [];

		const cidrConfig: ScanConfig = {
			...baseConfig,
			target: "127.0.0.0/24",
			targetCidr: "127.0.0.0/24",
			scope: {
				rawTarget: "127.0.0.0/24",
				allowedHosts: [],
				allowedCidrs: ["127.0.0.0/24"],
				allowedPorts: [],
				allowSubdomains: false,
			},
			outputDir: outDir,
		};

		const result = await runScanPipeline(cidrConfig, {
			localIps: new Set(["127.0.0.254"]),
			onHostsStart: () => stageSummaries.push("start:Hosts"),
			onHostsDiscovered: (hosts) => stageSummaries.push(`done:Hosts:${hosts.join(",")}`),
			onStageStart: (stage) => stageSummaries.push(`start:${stage}`),
			onStageComplete: (stage, summary) => stageSummaries.push(`${stage}:${summary}`),
			runCmd: (cmd) => {
				if (cmd[0] === "nmap" && cmd.includes("-sn")) {
					return Promise.resolve({
						exitCode: 0,
						stdout: `<nmaprun>
							<host><status state="up"/><address addr="127.0.0.100" addrtype="ipv4"/></host>
							<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/></host>
						</nmaprun>`,
						stderr: "",
						timedOut: false,
					});
				}
				if (cmd[0] === "nmap") {
					const host = cmd[cmd.length - 1];
					if (host === "127.0.0.100") {
						return Promise.resolve({
							exitCode: 0,
							stdout: `<nmaprun><host><address addr="127.0.0.100" addrtype="ipv4"/><ports/></host></nmaprun>`,
							stderr: "",
							timedOut: false,
						});
					}
					return Promise.resolve({
						exitCode: 0,
						stdout: `<nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="${server.port}"><state state="open"/><service name="http" product="nginx"/></port><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9p1"/></port></ports></host></nmaprun>`,
						stderr: "",
						timedOut: false,
					});
				}
				if (cmd[0] === "katana") {
					return Promise.resolve({
						exitCode: 0,
						stdout: JSON.stringify({
							request: { method: "GET", endpoint: `${baseUrl}/search?q=hello` },
							response: { status_code: 200 },
						}),
						stderr: "",
						timedOut: false,
					});
				}
				if (cmd[0] === "nuclei" && !cmd.includes("-validate")) {
					nucleiCmds.push(cmd);
					if (cmd.includes("network/")) {
						return Promise.resolve({
							exitCode: 0,
							stdout: JSON.stringify({
								"template-id": "ssh-detect",
								"info": { name: "OpenSSH Detected", severity: "info", tags: ["network", "ssh"] },
								"matched-at": "127.0.0.1:22",
							}),
							stderr: "",
							timedOut: false,
						});
					}
				}
				return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
			},
		});

		expect(stageSummaries.slice(0, 3)).toEqual([
			"start:Hosts",
			"done:Hosts:127.0.0.100,127.0.0.1",
			"start:Recon",
		]);
		expect(stageSummaries.some((s) => s.includes("Recon:hosts=1 (skipped=1)"))).toBe(true);
		expect(nucleiCmds.some((c) => c.join(" ").includes("127.0.0.100"))).toBe(false);
		expect(result.findings.some((f) => f.status === "Confirmed" && f.endpointUrl.includes("/search"))).toBe(true);
		expect(result.findings.some((f) => f.endpointUrl === "127.0.0.1:22")).toBe(true);

		const reportMd = await Bun.file(join(outDir, "report.md")).text();
		expect(reportMd).toContain("## Discovered Hosts");
		expect(reportMd).toContain("### `127.0.0.1`");
		expect(reportMd).not.toContain("127.0.0.100");

		const emptyCidrOut = join(TEMP_OUT, "cidr-all-portless");
		const slash32Events: string[] = [];
		const emptyResult = await runScanPipeline(
			{ ...cidrConfig, target: "127.0.0.100/32", targetCidr: undefined, outputDir: emptyCidrOut },
			{
				localIps: new Set(),
				onHostsStart: () => slash32Events.push("start:Hosts"),
				onHostsDiscovered: () => slash32Events.push("done:Hosts"),
				onStageStart: (stage) => slash32Events.push(`start:${stage}`),
				runCmd: (cmd) => {
					if (cmd[0] === "nmap" && cmd.includes("-sn")) {
						return Promise.resolve({
							exitCode: 0,
							stdout: `<nmaprun><host><status state="up"/><address addr="127.0.0.100" addrtype="ipv4"/></host></nmaprun>`,
							stderr: "",
							timedOut: false,
						});
					}
					return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
				},
			},
		);
		expect(slash32Events[0]).toBe("start:Recon");
		expect(slash32Events).not.toContain("start:Hosts");
		expect(emptyResult.graph.services).toEqual([]);
		expect(emptyResult.graph.endpoints).toEqual([]);
		expect(emptyResult.findings).toEqual([]);
	});

	it("skips Recon and Graph stages when preloadedGraph (--use-cache) is provided and writes graph.json on normal scans", async () => {
		const normalOut = join(TEMP_OUT, "normal-graph-persist");
		const normalRes = await runScanPipeline({ ...baseConfig, outputDir: normalOut }, {
			whichFn: (bin) => `/usr/local/bin/${bin}`,
			runCmd: (cmd, timeoutMs) => {
				if (cmd[0] === "httpx") {
					return Promise.resolve({
						exitCode: 0,
						stdout: JSON.stringify({ url: baseUrl, status_code: 200, title: "Demo", tech: ["WordPress:4.7.1", "PHP:7.4"] }),
						stderr: "",
						timedOut: false,
					});
				}
				return createMockSubprocessRunner()(cmd, timeoutMs);
			},
		});
		expect(normalRes.graph.technologies).toContain("wordpress");
		expect(normalRes.graph.technologies).toContain("php");
		expect(await Bun.file(join(normalOut, "graph.json")).exists()).toBe(true);

		const reuseOut = join(TEMP_OUT, "reuse-graph");
		const invokedBins: string[] = [];
		const stages: string[] = [];
		const completed: string[] = [];
		const reuseRes = await runScanPipeline(
			{ ...baseConfig, outputDir: reuseOut },
			{
				preloadedGraph: normalRes.graph,
				onStageStart: (stage) => stages.push(stage),
				onStageComplete: (stage, summary) => completed.push(`${stage}:${summary}`),
				runCmd: (cmd) => {
					invokedBins.push(cmd[0] ?? "");
					if (cmd[0] === "nuclei" && cmd.includes("-validate")) {
						return Promise.resolve({ exitCode: 0, stdout: "ok", stderr: "", timedOut: false });
					}
					return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
				},
			},
		);

		expect(invokedBins).not.toContain("nmap");
		expect(invokedBins).not.toContain("ffuf");
		expect(invokedBins).not.toContain("katana");
		expect(stages).toEqual(["Scan", "Verify", "Compile"]);
		expect(completed[0]).toBe("Recon:skipped (cached)");
		expect(completed[1]).toContain("Graph:skipped (cached:");
		expect(reuseRes.findings.some((f) => f.status === "Confirmed")).toBe(true);
	});
});
