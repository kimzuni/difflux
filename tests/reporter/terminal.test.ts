import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	formatDurationMs,
	renderStageStart,
	renderStageSummary,
	renderTerminalTree,
	SPINNER_FRAMES,
} from "@/reporter/index.ts";
import {
	type AttackSurfaceGraph,
	type VulnerabilityFinding,
} from "@/types/index.ts";



function createBaseGraph(overrides: Partial<AttackSurfaceGraph> = {}): AttackSurfaceGraph {
	return {
		target: "http://192.168.56.114",
		generatedAt: "2026-12-11T00:00:00.000Z",
		services: [],
		endpoints: [],
		technologies: [],
		authContexts: [],
		...overrides,
	};
}



describe("Terminal tree renderer", () => {
	it("renders empty graph placeholder and stage indicators without ANSI when noColor is set", () => {
		const startPlain = renderStageStart("Recon", { noColor: true });
		expect(startPlain).toBe("- Recon   running...");
		expect(startPlain).toBe(Bun.stripANSI(startPlain));
		expect(renderStageStart("Recon", { noColor: true }, SPINNER_FRAMES[1])).toBe("\\ Recon   running...");
		expect(renderStageStart("Recon", { noColor: true }, SPINNER_FRAMES[2])).toBe("| Recon   running...");
		expect(renderStageStart("Recon", { noColor: true }, SPINNER_FRAMES[3])).toBe("/ Recon   running...");

		const startColored = renderStageStart("Recon", { useColor: true });
		expect(startColored).not.toBe(Bun.stripANSI(startColored));
		expect(Bun.stripANSI(startColored)).toBe("- Recon   running...");

		const stage = renderStageSummary("Recon", "services=3, endpoints=2", { noColor: true });
		expect(stage).toBe("✔ Recon   services=3, endpoints=2");
		expect(stage).toBe(Bun.stripANSI(stage));

		expect(formatDurationMs(-5)).toBe("0ms");
		expect(formatDurationMs(420)).toBe("420ms");
		expect(formatDurationMs(1_540)).toBe("1.5s");
		expect(formatDurationMs(72_400)).toBe("1m 12.4s");
		expect(renderStageSummary("Recon", "services=3", { noColor: true }, 1_250)).toBe("✔ Recon   services=3 (1.3s)");
		expect(renderStageSummary("Recon", "skipped (cached)", { noColor: true }, 0)).toBe("- Recon   skipped (cached) (0ms)");

		const coloredStage = renderStageSummary("Graph", "endpoints=2", { useColor: true });
		expect(coloredStage).not.toBe(Bun.stripANSI(coloredStage));
		expect(Bun.stripANSI(coloredStage)).toBe("✔ Graph   endpoints=2");

		const emptyTree = renderTerminalTree(
			{ graph: createBaseGraph(), findings: [] },
			{ noColor: true },
		);
		expect(emptyTree).toMatch(/^192\.168\.56\.114\n/);
		expect(emptyTree).toContain("└── (no services or endpoints discovered)");
	});

	it("renders multi-service hierarchy, endpoint params/sources, findings, diff summaries, and warnings", () => {
		const graph = createBaseGraph({
			technologies: ["apache", "openssh"],
			services: [
				{
					host: "192.168.56.114",
					port: 22,
					protocol: "tcp",
					service: "ssh",
					product: "OpenSSH",
					version: "8.9p1",
					isHttp: false,
					technologies: ["openssh"],
				},
				{
					host: "192.168.56.114",
					port: 80,
					protocol: "tcp",
					service: "http",
					product: "Apache",
					isHttp: true,
					scheme: "http",
					technologies: ["apache"],
				},
				{
					host: "192.168.56.114",
					port: 443,
					protocol: "tcp",
					service: "https",
					isHttp: true,
					scheme: "https",
					technologies: [],
				},
			],
			endpoints: [
				{
					id: "GET:http://192.168.56.114/secret",
					url: "http://192.168.56.114/secret",
					method: "GET",
					path: "/secret",
					queryParams: ["s"],
					formFields: ["token", "s"],
					headers: {},
					statusCode: 200,
					authRequired: false,
					attackSurfaceScore: 5,
					tags: [],
					source: "ffuf",
				},
				{
					id: "GET:https://192.168.56.114/",
					url: "https://192.168.56.114/",
					method: "GET",
					path: "/",
					queryParams: [],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 1,
					tags: [],
					source: "katana",
				},
				{
					id: "GET:http://192.168.56.114:8080/admin",
					url: "http://192.168.56.114:8080/admin",
					method: "POST",
					path: "/admin",
					queryParams: [],
					formFields: ["id"],
					headers: {},
					statusCode: 403,
					authRequired: true,
					attackSurfaceScore: 8,
					tags: [],
					source: "manual",
				},
				{
					id: "GET:invalid-url",
					url: "not-a-valid-url",
					method: "GET",
					path: "/broken",
					queryParams: [],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 0,
					tags: [],
					source: "manual",
				},
			],
		});

		const findings: VulnerabilityFinding[] = [
			{
				id: "f-confirmed",
				title: "Reflected XSS on /secret",
				severity: "high",
				status: "Confirmed",
				category: "xss",
				endpointUrl: "http://192.168.56.114/secret/",
				parameter: "s",
				description: "Payload reflected unescaped.",
				source: "heuristic",
				evidence: {
					baseline: { status: 200, bodyLength: 100, latencyMs: 12, structureHash: "a", headers: {} },
					probeRequest: { method: "GET", url: "http://192.168.56.114/secret?s=canary", headers: {} },
					probeResponse: { status: 200, bodyLength: 145, latencyMs: 650, structureHash: "b", headers: {} },
					diff: {
						statusDelta: 0,
						lengthDelta: 45,
						latencyDeltaMs: 638,
						structureHashChanged: true,
						reflectionMatched: true,
						matchedIndicators: ["<script>", "alert"],
					},
					curlCommand: "curl http://192.168.56.114/secret?s=canary",
				},
				detectedAt: "2026-12-11T00:00:00.000Z",
			},
			{
				id: "f-suspected",
				title: "Potential IDOR",
				severity: "medium",
				status: "Suspected",
				category: "idor",
				endpointUrl: "http://192.168.56.114/secret",
				description: "Smaller body on alternate ID.",
				source: "ai-chain",
				evidence: {
					baseline: { status: 200, bodyLength: 200, latencyMs: 10, structureHash: "a", headers: {} },
					probeRequest: { method: "GET", url: "http://192.168.56.114/secret?id=2", headers: {} },
					probeResponse: { status: 403, bodyLength: 150, latencyMs: 15, structureHash: "b", headers: {} },
					diff: {
						statusDelta: 203,
						lengthDelta: -50,
						latencyDeltaMs: 5,
						structureHashChanged: true,
						reflectionMatched: false,
						matchedIndicators: [],
					},
					curlCommand: "curl http://192.168.56.114/secret?id=2",
				},
				detectedAt: "2026-12-11T00:00:00.000Z",
			},
			{
				id: "f-fp",
				title: "Ignored False Positive",
				severity: "low",
				status: "FalsePositive",
				category: "other",
				endpointUrl: "http://192.168.56.114/secret",
				description: "Suppressed.",
				source: "heuristic",
				detectedAt: "2026-12-11T00:00:00.000Z",
			},
			{
				id: "f-unmapped",
				title: "Server Banner Disclosure",
				severity: "info",
				status: "Confirmed",
				category: "nuclei",
				endpointUrl: "http://192.168.56.114/other-unmapped",
				description: "Nuclei matched info template.",
				source: "nuclei",
				detectedAt: "2026-12-11T00:00:00.000Z",
			},
			{
				id: "f-unmatched-port",
				title: "Auxiliary Service Exposure",
				severity: "low",
				status: "Confirmed",
				category: "nuclei",
				endpointUrl: "http://192.168.56.114:9090/metrics",
				description: "Matched on port outside discovered services.",
				source: "nuclei",
				detectedAt: "2026-12-11T00:00:00.000Z",
			},
		];

		const plain = renderTerminalTree(
			{
				graph,
				findings,
				warnings: [
					"Hypothesis \"SQLi\" skipped: The operation timed out.",
				],
			},
			{ noColor: true, showAll: true },
		);

		expect(plain).toBe(Bun.stripANSI(plain));
		expect(plain).toContain("192.168.56.114 [apache, openssh]");
		expect(plain).toContain("├── 22/tcp ssh (OpenSSH 8.9p1)");
		expect(plain).toContain("├── 80/tcp http (Apache)");
		expect(plain).toContain("│   ├── GET /secret [ffuf] (params: s, token) [200]");
		expect(plain).toContain("[CONFIRMED] [HIGH] Reflected XSS on /secret (xss, heuristic param=s — 200->200, +45B, reflected, indicators=<script>,alert, +638ms)");
		expect(plain).toContain("[SUSPECTED] [MEDIUM] Potential IDOR (idor, ai-chain — 200->403, -50B)");
		expect(plain).toContain("│   └── [CONFIRMED] [INFO] Server Banner Disclosure (nuclei, nuclei)");
		expect(plain).not.toContain("Ignored False Positive");
		expect(plain).toContain("├── 443/tcp https");
		expect(plain).toContain("│   └── GET / [katana]");
		expect(plain).toContain("├── POST /admin [manual] (params: id) [403]");
		expect(plain).toContain("├── GET /broken [manual]");
		expect(plain).toContain("├── Findings");
		expect(plain).toContain("[CONFIRMED] [LOW] Auxiliary Service Exposure (nuclei, nuclei)");
		expect(plain).toContain("└── Warnings (1)");
		expect(plain).toContain("    └── ⚠ Hypothesis \"SQLi\" skipped: The operation timed out.");

		const findingsOnly = renderTerminalTree({ graph, findings }, { noColor: true });
		expect(findingsOnly).toContain("80/tcp http (Apache)");
		expect(findingsOnly).toContain("GET /secret [ffuf]");
		expect(findingsOnly).toContain("Server Banner Disclosure");
		expect(findingsOnly).not.toContain("22/tcp ssh");
		expect(findingsOnly).not.toContain("443/tcp https");
		expect(findingsOnly).not.toContain("POST /admin");

		const noFindingsHint = renderTerminalTree({ graph, findings: [] }, { noColor: true });
		expect(noFindingsHint).toContain("--show-all");

		const colored = renderTerminalTree({ graph, findings }, { useColor: true });
		expect(colored).not.toBe(Bun.stripANSI(colored));
		expect(Bun.stripANSI(colored)).toContain("[CONFIRMED] [HIGH] Reflected XSS on /secret");
	});

	it("merges /path and /path/ into /path(/) when results match while keeping differing results separate", () => {
		const graph = createBaseGraph({
			services: [
				{
					host: "192.168.56.114",
					port: 80,
					protocol: "tcp",
					service: "http",
					isHttp: true,
					scheme: "http",
					technologies: [],
				},
			],
			endpoints: [
				{
					id: "GET:http://192.168.56.114/secret",
					url: "http://192.168.56.114/secret",
					method: "GET",
					path: "/secret",
					queryParams: ["s"],
					formFields: [],
					headers: {},
					statusCode: 200,
					authRequired: false,
					attackSurfaceScore: 5,
					tags: [],
					source: "ffuf",
				},
				{
					id: "GET:http://192.168.56.114/secret/",
					url: "http://192.168.56.114/secret/",
					method: "GET",
					path: "/secret/",
					queryParams: ["s"],
					formFields: [],
					headers: {},
					statusCode: 200,
					authRequired: false,
					attackSurfaceScore: 5,
					tags: [],
					source: "katana",
				},
				{
					id: "GET:http://192.168.56.114/login",
					url: "http://192.168.56.114/login",
					method: "GET",
					path: "/login",
					queryParams: [],
					formFields: [],
					headers: {},
					statusCode: 301,
					authRequired: false,
					attackSurfaceScore: 1,
					tags: [],
					source: "ffuf",
				},
				{
					id: "GET:http://192.168.56.114/login/",
					url: "http://192.168.56.114/login/",
					method: "GET",
					path: "/login/",
					queryParams: [],
					formFields: ["user"],
					headers: {},
					statusCode: 200,
					authRequired: false,
					attackSurfaceScore: 4,
					tags: [],
					source: "katana",
				},
			],
		});

		const findings: VulnerabilityFinding[] = [
			{
				id: "f1",
				title: "Unencoded Parameter Reflection (s)",
				severity: "medium",
				status: "Confirmed",
				category: "xss",
				endpointUrl: "http://192.168.56.114/secret",
				parameter: "s",
				description: "Reflected",
				source: "heuristic",
				detectedAt: "2026-12-11T00:00:00.000Z",
			},
			{
				id: "f2",
				title: "Unencoded Parameter Reflection (s)",
				severity: "medium",
				status: "Confirmed",
				category: "xss",
				endpointUrl: "http://192.168.56.114/secret/",
				parameter: "s",
				description: "Reflected",
				source: "heuristic",
				detectedAt: "2026-12-11T00:00:00.000Z",
			},
		];

		const output = renderTerminalTree({ graph, findings }, { noColor: true, showAll: true });
		expect(output).toContain("├── GET /secret(/) [ffuf, katana] (params: s) [200]");
		expect(output.match(/Unencoded Parameter Reflection \(s\)/g)).toHaveLength(1);
		expect(output).toContain("├── GET /login [ffuf] [301]");
		expect(output).toContain("└── GET /login/ [katana] (params: user) [200]");
	});

	it("renders only the host part of URL targets as the tree root, keeping CIDR ranges intact", () => {
		const rootOf = (target: string) => renderTerminalTree({ graph: createBaseGraph({ target, technologies: [] }), findings: [] }, { noColor: true }).split("\n")[0];
		expect(rootOf("https://app.example.com:8443/login?x=1")).toBe("app.example.com");
		expect(rootOf("http://192.168.56.114:8080/")).toBe("192.168.56.114");
		expect(rootOf("http://[::1]:8080/")).toBe("[::1]");
		expect(rootOf("app.example.com:8080")).toBe("app.example.com");
		expect(rootOf("192.168.56.0/24")).toBe("192.168.56.0/24");
		expect(rootOf("bad host")).toBe("bad host");
	});

	it("groups services under per-host branches for CIDR or multi-host attack surface graphs", () => {
		const multiHostGraph = createBaseGraph({
			target: "192.168.56.0/24",
			technologies: ["apache", "nginx", "openssh"],
			services: [
				{
					host: "192.168.56.114",
					port: 22,
					protocol: "tcp",
					service: "ssh",
					product: "OpenSSH",
					isHttp: false,
					technologies: ["openssh"],
				},
				{
					host: "192.168.56.114",
					port: 80,
					protocol: "tcp",
					service: "http",
					product: "Apache",
					isHttp: true,
					scheme: "http",
					technologies: ["apache"],
				},
				{
					host: "192.168.56.115",
					port: 8080,
					protocol: "tcp",
					service: "http",
					product: "nginx",
					isHttp: true,
					scheme: "http",
					technologies: ["nginx"],
				},
			],
			endpoints: [
				{
					id: "GET:http://192.168.56.114/secret",
					url: "http://192.168.56.114/secret",
					method: "GET",
					path: "/secret",
					queryParams: ["s"],
					formFields: [],
					headers: {},
					statusCode: 200,
					authRequired: false,
					attackSurfaceScore: 5,
					tags: [],
					source: "ffuf",
				},
				{
					id: "GET:http://192.168.56.115:8080/",
					url: "http://192.168.56.115:8080/",
					method: "GET",
					path: "/",
					queryParams: [],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 1,
					tags: [],
					source: "nmap",
				},
			],
		});

		const tree = renderTerminalTree({ graph: multiHostGraph, findings: [] }, { noColor: true, showAll: true });
		expect(tree).toContain("192.168.56.0/24 [apache, nginx, openssh]");
		expect(tree).toContain("├── 192.168.56.114");
		expect(tree).toContain("│   ├── 22/tcp ssh (OpenSSH)");
		expect(tree).toContain("│   └── 80/tcp http (Apache)");
		expect(tree).toContain("│       └── GET /secret [ffuf] (params: s) [200]");
		expect(tree).toContain("└── 192.168.56.115");
		expect(tree).toContain("    └── 8080/tcp http (nginx)");

		const filteredMulti = renderTerminalTree(
			{
				graph: multiHostGraph,
				findings: [
					{
						id: "f-host1-ssh",
						title: "OpenSSH Banner Disclosure",
						severity: "info",
						status: "Confirmed",
						category: "misconfig",
						endpointUrl: "192.168.56.114:22",
						description: "SSH banner detected",
						source: "nuclei",
						detectedAt: "2026-12-11T00:00:00.000Z",
					},
					{
						id: "f-host1",
						title: "XSS on /secret",
						severity: "high",
						status: "Confirmed",
						category: "xss",
						endpointUrl: "http://192.168.56.114/secret",
						description: "Reflected",
						source: "heuristic",
						detectedAt: "2026-12-11T00:00:00.000Z",
					},
					{
						id: "f-host2-unmatched",
						title: "Unlisted Port Info",
						severity: "low",
						status: "Confirmed",
						category: "nuclei",
						endpointUrl: "http://192.168.56.115:9090/info",
						description: "Host matched, port unmatched",
						source: "nuclei",
						detectedAt: "2026-12-11T00:00:00.000Z",
					},
				],
			},
			{ noColor: true },
		);
		expect(filteredMulti).toContain("├── 192.168.56.114");
		expect(filteredMulti).toContain("│   ├── 22/tcp ssh (OpenSSH)");
		expect(filteredMulti).toContain("│   │   └── [CONFIRMED] [INFO] OpenSSH Banner Disclosure");
		expect(filteredMulti).toContain("│   └── 80/tcp http (Apache)");
		expect(filteredMulti).toContain("└── 192.168.56.115");
		expect(filteredMulti).toContain("    └── Findings");
		expect(filteredMulti).toContain("        └── [CONFIRMED] [LOW] Unlisted Port Info");
		expect(filteredMulti).not.toContain("8080/tcp http");

		const dedupedTree = renderTerminalTree(
			{
				graph: multiHostGraph,
				findings: [
					{
						id: "f-dup-1",
						title: "Apache Tomcat Example Scripts - Detect",
						severity: "info",
						status: "Confirmed",
						category: "misconfig",
						endpointUrl: "http://192.168.56.115:8080/examples/servlets",
						description: "Detected",
						source: "nuclei",
						detectedAt: "2026-12-11T00:00:00.000Z",
					},
					{
						id: "f-dup-2",
						title: "Apache Tomcat Example Scripts - Detect",
						severity: "info",
						status: "Confirmed",
						category: "misconfig",
						endpointUrl: "http://192.168.56.115:8080/examples/jsp",
						description: "Detected",
						source: "nuclei",
						detectedAt: "2026-12-11T00:00:00.000Z",
					},
				],
			},
			{ noColor: true },
		);
		expect(dedupedTree).toContain("[CONFIRMED] [INFO] Apache Tomcat Example Scripts - Detect (misconfig, nuclei) (x2)");
		expect(dedupedTree.match(/Apache Tomcat Example Scripts - Detect/g)).toHaveLength(1);
	});
});
