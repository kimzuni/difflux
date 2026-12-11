import {
	type AttackSurfaceGraph,
	type ServiceNode,
	type Severity,
	type VulnerabilityCategory,
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	isCidrTargetInput,
} from "@/verifier/index.ts";

import {
	type ReportInput,
} from "./writer.ts";



const SEVERITY_ORDER: Record<Severity, number> = {
	critical: 0,
	high: 1,
	medium: 2,
	low: 3,
	info: 4,
};

const DEFAULT_REMEDIATIONS: Record<VulnerabilityCategory, string> = {
	"sqli": "Use parameterized queries or prepared statements and validate input types strictly.",
	"xss": "Apply context-aware output encoding and enforce a strict Content-Security-Policy.",
	"path-traversal": "Resolve canonical paths against an allowlisted base directory and reject parent segments.",
	"idor": "Enforce server-side object-level authorization checks on every resource identifier.",
	"ssrf": "Validate outbound URLs against an allowlist and block private/metadata IP ranges.",
	"ssti": "Avoid passing untrusted user input directly into template engines; use sandboxed templates.",
	"auth": "Enforce strict authentication, session validation, and role-based access control on protected routes.",
	"misconfig": "Harden server configuration, disable verbose headers/debug modes, and apply least privilege.",
	"nuclei": "Review the matched template advisory and apply vendor patches or configuration hardening.",
	"other": "Validate untrusted input, enforce strict authorization, and review differential behavior.",
};



function sortFindings(findings: VulnerabilityFinding[]): VulnerabilityFinding[] {
	return [...findings].sort((a, b) => {
		const statusRank = (s: VulnerabilityFinding["status"]) => (s === "Confirmed" ? 0 : s === "Suspected" ? 1 : 2);
		const byStatus = statusRank(a.status) - statusRank(b.status);
		if (byStatus !== 0) return byStatus;
		return SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
	});
}

function renderSummarySection(input: ReportInput): string[] {
	const { graph, metrics } = input;
	return [
		"## Summary",
		"",
		"| Metric | Value |",
		"| --- | --- |",
		`| Target | \`${graph.target}\` |`,
		`| Mode | \`${metrics.mode}\` |`,
		`| Total Duration | ${metrics.totalDurationMs} ms |`,
		`| Discovered Services | ${graph.services.length} |`,
		`| Discovered Endpoints | ${graph.endpoints.length} |`,
		`| Confirmed Findings | ${metrics.counts.confirmed} |`,
		`| Suspected Findings | ${metrics.counts.suspected} |`,
		`| False Positives Filtered | ${metrics.counts.falsePositivesFiltered} |`,
		`| Compiled Nuclei Templates | ${metrics.counts.compiledTemplates} |`,
		`| LLM Tokens Used | ${metrics.llmUsage.totalTokens} |`,
		"",
	];
}

function renderFindingBlock(finding: VulnerabilityFinding, index: number): string[] {
	const lines: string[] = [
		`### ${index + 1}. [${finding.severity.toUpperCase()}] ${finding.title}`,
		"",
		`- **Status**: \`${finding.status}\``,
		`- **Category**: \`${finding.category}\``,
		`- **Source**: \`${finding.source}\``,
		`- **Endpoint**: \`${finding.endpointUrl}\``,
	];

	if (finding.parameter) {
		lines.push(`- **Parameter**: \`${finding.parameter}\``);
	}
	lines.push(`- **Description**: ${finding.description}`);
	lines.push(`- **Remediation**: ${finding.remediation ?? DEFAULT_REMEDIATIONS[finding.category]}`);

	if (finding.nucleiTemplatePath) {
		lines.push(`- **Nuclei YAML Template**: \`${finding.nucleiTemplatePath}\``);
	}

	if (finding.evidence) {
		const { baseline, probeResponse, diff, curlCommand } = finding.evidence;
		lines.push(
			"",
			"**Differential Verification Evidence:**",
			"",
			`- Baseline: HTTP ${baseline.status}, ${baseline.bodyLength} bytes, ${baseline.latencyMs} ms`,
			`- Probe: HTTP ${probeResponse.status}, ${probeResponse.bodyLength} bytes, ${probeResponse.latencyMs} ms`,
			`- Deltas: status=${diff.statusDelta}, length=${diff.lengthDelta}, latency=${diff.latencyDeltaMs} ms, structureChanged=${diff.structureHashChanged}, reflection=${diff.reflectionMatched}`,
		);
		if (diff.matchedIndicators.length > 0) {
			lines.push(`- Matched Indicators: ${diff.matchedIndicators.map((m) => `\`${m}\``).join(", ")}`);
		}
		lines.push(
			"",
			"**Reproducible curl:**",
			"",
			"```bash",
			curlCommand,
			"```",
		);
	}

	lines.push("");
	return lines;
}

function renderTechOverview(graph: AttackSurfaceGraph): string[] {
	if (graph.technologies.length === 0) return [];
	return [
		"## Detected Technologies",
		"",
		graph.technologies.map((t) => `- \`${t}\``).join("\n"),
		"",
	];
}

function renderDiscoveredHosts(graph: AttackSurfaceGraph): string[] {
	const byHost = new Map<string, ServiceNode[]>();
	for (const svc of graph.services) {
		const list = byHost.get(svc.host) ?? [];
		list.push(svc);
		byHost.set(svc.host, list);
	}
	if (byHost.size === 0 || (byHost.size === 1 && !isCidrTargetInput(graph.target))) {
		return [];
	}

	const lines: string[] = ["## Discovered Hosts", ""];
	for (const [host, hostServices] of byHost.entries()) {
		lines.push(`### \`${host}\``, "");
		for (const svc of hostServices) {
			const detail = [svc.product, svc.version].filter(Boolean).join(" ");
			const suffix = detail ? ` (${detail})` : "";
			lines.push(`- \`${svc.port}/${svc.protocol}\` ${svc.service}${suffix}`);
		}
		lines.push("");
	}
	return lines;
}

/** Renders a structured Markdown security scan report (`report.md`) from pipeline results. */
export function renderMarkdownReport(input: ReportInput): string {
	const sorted = sortFindings(input.findings.filter((f) => f.status !== "FalsePositive"));
	const lines: string[] = [
		"# difflux Scan Report",
		"",
		`Generated at: \`${input.metrics.finishedAt}\``,
		"",
		...renderSummarySection(input),
		...renderDiscoveredHosts(input.graph),
		...renderTechOverview(input.graph),
		"## Findings",
		"",
	];

	if (sorted.length === 0) {
		lines.push("No confirmed or suspected findings were detected.", "");
	} else {
		for (let i = 0; i < sorted.length; i++) {
			const finding = sorted[i];
			if (finding) {
				lines.push(...renderFindingBlock(finding, i));
			}
		}
	}

	if (input.warnings && input.warnings.length > 0) {
		lines.push("## Warnings", "");
		for (const warn of input.warnings) {
			lines.push(`- ${warn}`);
		}
		lines.push("");
	}

	return lines.join("\n");
}
