import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildAttackSurfaceGraph,
} from "@/graph/index.ts";
import {
	type ScanMetrics,
} from "@/orchestrator/index.ts";
import {
	renderMarkdownReport,
} from "@/reporter/index.ts";
import {
	type VulnerabilityFinding,
} from "@/types/index.ts";



const SAMPLE_METRICS: ScanMetrics = {
	target: "http://app.local:8080",
	mode: "ai-hybrid",
	probePolicyBypassed: false,
	startedAt: 1796947200000,
	finishedAt: 1796947205000,
	totalDurationMs: 5000,
	stages: [{ stage: "Recon", durationMs: 1000, status: "ok" }],
	hypothesesProposed: 2,
	probesExecuted: 12,
	llmUsage: { promptTokens: 200, completionTokens: 80, totalTokens: 280 },
	counts: {
		confirmed: 2,
		suspected: 0,
		falsePositivesFiltered: 10,
		compiledTemplates: 1,
	},
};

const SAMPLE_FINDINGS: VulnerabilityFinding[] = [
	{
		id: "f-low",
		title: "Server Header Disclosure",
		severity: "low",
		status: "Confirmed",
		category: "misconfig",
		endpointUrl: "http://app.local:8080/",
		description: "Server banner discloses nginx version.",
		source: "nuclei",
		detectedAt: 1796947202000,
	},
	{
		id: "f-high",
		title: "SQL Syntax Error Disclosure",
		severity: "high",
		status: "Confirmed",
		category: "sqli",
		endpointUrl: "http://app.local:8080/items?id=1",
		parameter: "id",
		description: "Differential probe triggered database syntax error.",
		source: "heuristic",
		nucleiTemplatePath: "/tmp/templates/difflux-sqli-1.yaml",
		detectedAt: 1796947203000,
		evidence: {
			baseline: { status: 200, bodyLength: 40, latencyMs: 10, structureHash: "h1", headers: {} },
			probeRequest: { method: "GET", url: "http://app.local:8080/items?id=1'", headers: {} },
			probeResponse: { status: 500, bodyLength: 120, latencyMs: 18, structureHash: "h2", headers: {} },
			diff: {
				statusDelta: 300,
				lengthDelta: 80,
				latencyDeltaMs: 8,
				structureHashChanged: true,
				reflectionMatched: false,
				matchedIndicators: ["sql syntax"],
			},
			curlCommand: "curl -sS -i 'http://app.local:8080/items?id=1'\\'''",
		},
	},
];



describe("renderMarkdownReport", () => {
	it("renders Markdown report sorted by severity with evidence, curl PoC, template path, and remediation", () => {
		const graph = buildAttackSurfaceGraph({
			target: "http://app.local:8080",
			services: [
				{
					host: "app.local",
					port: 8080,
					protocol: "tcp",
					service: "http",
					isHttp: true,
					scheme: "http",
					technologies: ["nginx"],
				},
			],
		});

		const md = renderMarkdownReport({
			graph,
			findings: SAMPLE_FINDINGS,
			metrics: SAMPLE_METRICS,
			warnings: ["katana timed out"],
		});

		expect(md).toContain("# difflux Scan Report");
		expect(md).toContain("| Confirmed Findings | 2 |");
		expect(md).toContain("| False Positives Filtered | 10 |");
		expect(md).toContain("```bash");
		expect(md).toContain("**Captured Evidence & Baseline Diff:**");
		expect(md).toContain("- **Verdict**: `Confirmed` — matched indicators (sql syntax); HTTP status changed (200 -> 500); response structure changed");
		expect(md).toContain("| HTTP Status | `200` | `500` | `+300` |");
		expect(md).toContain("**Verification Criteria (오탐 판별 기준):**");
		expect(md).toContain("**Reproducible Command:**");
		expect(md).toContain("/tmp/templates/difflux-sqli-1.yaml");
		expect(md).toContain("parameterized queries");
		expect(md).toContain("## Warnings");
		expect(md.indexOf("[HIGH]")).toBeLessThan(md.indexOf("[LOW]"));
		expect(md).toContain("| Differential Verified Findings | 1 |");
		expect(md).toContain("| Scanner & Service Matches | 1 |");
		expect(md).not.toContain("## Findings");
		const differential = md.indexOf("## Differential Verified Findings");
		const scanner = md.indexOf("## Scanner & Service Matches");
		expect(differential).toBeGreaterThan(-1);
		expect(md.slice(differential, scanner)).toContain("### 1. [HIGH] SQL Syntax Error Disclosure");
		expect(md.slice(scanner)).toContain("### 1. [LOW] Server Header Disclosure");
	});

	it("renders all three evidence blocks for scanner findings and omits FalsePositives from report.md", () => {
		const graph = buildAttackSurfaceGraph({ target: "10.0.0.5" });
		const scannerFinding: VulnerabilityFinding = {
			id: "nmap:ftp-anon:10.0.0.5:21",
			title: "Anonymous FTP Login Allowed",
			severity: "high",
			status: "Confirmed",
			category: "auth",
			endpointUrl: "10.0.0.5:21",
			description: "FTP service permits anonymous login.",
			source: "nmap",
			toolEvidence: {
				tool: "nmap",
				checks: ["ftp-anon"],
				output: "Anonymous FTP login allowed (FTP code 230)",
				commands: ["nmap -Pn -p 21 --script ftp-anon 10.0.0.5"],
				verificationCriteria: { pass: ["ftp-anon reports code 230"], fail: ["FTP code 530"] },
			},
			detectedAt: 1797033600000,
		};
		const filtered: VulnerabilityFinding = { ...scannerFinding, id: "fp", title: "Filtered Catch-all Exposure", status: "FalsePositive" };
		const md = renderMarkdownReport({ graph, findings: [filtered, scannerFinding], metrics: SAMPLE_METRICS });
		const block = md.slice(md.indexOf("### 1. [HIGH] Anonymous FTP Login Allowed"));
		const order = ["**Captured Evidence & Baseline Diff:**", "Anonymous FTP login allowed (FTP code 230)", "**Verification Criteria (오탐 판별 기준):**", "- **Pass**: `ftp-anon reports code 230`", "**Reproducible Command:**", "nmap -Pn -p 21 --script ftp-anon 10.0.0.5"];
		const positions = order.map((text) => block.indexOf(text));
		expect(positions.every((position) => position >= 0)).toBe(true);
		expect(positions).toEqual([...positions].sort((a, b) => a - b));
		expect(md).not.toContain("Filtered Catch-all Exposure");
	});

	it("renders empty-findings placeholder when no findings exist", () => {
		const graph = buildAttackSurfaceGraph({ target: "http://app.local:8080" });
		const md = renderMarkdownReport({ graph, findings: [], metrics: SAMPLE_METRICS });
		expect(md).toContain("## Differential Verified Findings");
		expect(md).toContain("No differentially verified findings were detected.");
		expect(md).toContain("## Scanner & Service Matches");
		expect(md).toContain("No scanner or service matches were detected.");
	});

	it("renders CVE, CWE, and CVSS classification lines for findings that carry them", () => {
		const graph = buildAttackSurfaceGraph({ target: "app.local:8080" });
		const finding: VulnerabilityFinding = {
			id: "CVE-2021-41773",
			title: "Apache Path Traversal",
			severity: "high",
			status: "Confirmed",
			category: "path-traversal",
			endpointUrl: "http://app.local:8080/cgi-bin",
			description: "Path traversal",
			source: "nuclei",
			classification: { cveIds: ["CVE-2021-41773"], cweIds: ["CWE-22"], cvssScore: 7.5 },
			detectedAt: Date.parse("2026-12-11T00:00:00.000Z"),
		};
		const md = renderMarkdownReport({ graph, findings: [finding], metrics: SAMPLE_METRICS });
		expect(md).toContain("- **CVE**: `CVE-2021-41773`");
		expect(md).toContain("- **CWE**: `CWE-22`");
		expect(md).toContain("- **CVSS Score**: `7.5`");
	});

	it("renders the generated-at line as a local timestamp plus a UTC unix timestamp", () => {
		const graph = buildAttackSurfaceGraph({ target: "app.local:8080" });
		const md = renderMarkdownReport({ graph, findings: [], metrics: SAMPLE_METRICS });
		const line = md.split("\n").find((l) => l.startsWith("Generated at:"));
		expect(line).toMatch(/^Generated at: [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} \(unix `1796947205`\)$/);
	});

	it("records probe policy status in the summary metadata", () => {
		const graph = buildAttackSurfaceGraph({ target: "app.local:8080" });
		expect(renderMarkdownReport({ graph, findings: [], metrics: SAMPLE_METRICS })).toContain("| Probe Policy | enforced |");
		const bypassed = renderMarkdownReport({ graph, findings: [], metrics: { ...SAMPLE_METRICS, probePolicyBypassed: true } });
		expect(bypassed).toContain("| Probe Policy | ⚠️ bypassed (`--no-probe-policy`) |");
	});

	it("renders per-host service overview for CIDR or multi-host scans", () => {
		const graph = buildAttackSurfaceGraph({
			target: "192.168.56.0/24",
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
					host: "192.168.56.115",
					port: 80,
					protocol: "tcp",
					service: "http",
					isHttp: true,
					scheme: "http",
					technologies: [],
				},
			],
		});
		const md = renderMarkdownReport({ graph, findings: [], metrics: SAMPLE_METRICS });
		expect(md).toContain("## Discovered Hosts");
		expect(md).toContain("### `192.168.56.114`");
		expect(md).toContain("- `22/tcp` ssh (OpenSSH 8.9p1)");
		expect(md).toContain("### `192.168.56.115`");
		expect(md).toContain("- `80/tcp` http");
	});
});
