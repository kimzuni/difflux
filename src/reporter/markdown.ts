import {
	type AttackSurfaceGraph,
	type ServiceNode,
	type Severity,
	type VulnerabilityCategory,
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	formatLocalDateTime,
} from "@/utils/index.ts";
import {
	isCidrTargetInput,
} from "@/verifier/index.ts";

import {
	renderFindingEvidenceSection,
} from "./evidence.ts";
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



const FINDING_GROUPS = [
	{
		heading: "## Differential Verified Findings",
		intro: "Confirmed or suspected by executed baseline-vs-probe HTTP requests with captured differential evidence.",
		empty: "No differentially verified findings were detected.",
	},
	{
		heading: "## Scanner & Service Matches",
		intro: "Reported by Nmap/Nuclei matches without a differential baseline; re-check them with the reproduction commands.",
		empty: "No scanner or service matches were detected.",
	},
] as const;



function sortFindings(findings: VulnerabilityFinding[]): VulnerabilityFinding[] {
	return [...findings].sort((a, b) => {
		const statusRank = (s: VulnerabilityFinding["status"]) => (s === "Confirmed" ? 0 : s === "Suspected" ? 1 : 2);
		const byStatus = statusRank(a.status) - statusRank(b.status);
		if (byStatus !== 0) return byStatus;
		return SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
	});
}

function isDifferentialFinding(finding: VulnerabilityFinding): boolean {
	return finding.evidence !== undefined;
}

function renderSummarySection(input: ReportInput, differentialCount: number, scannerCount: number): string[] {
	const { graph, metrics } = input;
	return [
		"## Summary",
		"",
		"| Metric | Value |",
		"| --- | --- |",
		`| Target | \`${graph.target}\` |`,
		`| Mode | \`${metrics.mode}\` |`,
		`| Probe Policy | ${metrics.probePolicyBypassed ? "⚠️ bypassed (`--no-probe-policy`)" : "enforced"} |`,
		`| Total Duration | ${metrics.totalDurationMs} ms |`,
		`| Discovered Services | ${graph.services.length} |`,
		`| Discovered Endpoints | ${graph.endpoints.length} |`,
		`| Confirmed Findings | ${metrics.counts.confirmed} |`,
		`| Suspected Findings | ${metrics.counts.suspected} |`,
		`| Differential Verified Findings | ${differentialCount} |`,
		`| Scanner & Service Matches | ${scannerCount} |`,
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

	if (finding.classification) {
		const { cveIds, cweIds, cvssScore } = finding.classification;
		if (cveIds?.length) lines.push(`- **CVE**: ${cveIds.map((id) => `\`${id}\``).join(", ")}`);
		if (cweIds?.length) lines.push(`- **CWE**: ${cweIds.map((id) => `\`${id}\``).join(", ")}`);
		if (cvssScore !== undefined) lines.push(`- **CVSS Score**: \`${cvssScore}\``);
	}

	if (finding.parameter) {
		lines.push(`- **Parameter**: \`${finding.parameter}\``);
	}
	lines.push(`- **Description**: ${finding.description}`);
	lines.push(`- **Remediation**: ${finding.remediation ?? DEFAULT_REMEDIATIONS[finding.category]}`);

	if (finding.nucleiTemplatePath) {
		lines.push(`- **Nuclei YAML Template**: \`${finding.nucleiTemplatePath}\``);
	}

	lines.push(...renderFindingEvidenceSection(finding));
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
	const differential = sorted.filter(isDifferentialFinding);
	const scanner = sorted.filter((f) => !isDifferentialFinding(f));
	const lines: string[] = [
		"# difflux Scan Report",
		"",
		`Generated at: ${formatLocalDateTime(input.metrics.finishedAt)} (unix \`${Math.floor(input.metrics.finishedAt / 1000)}\`)`,
		"",
		...renderSummarySection(input, differential.length, scanner.length),
		...renderDiscoveredHosts(input.graph),
		...renderTechOverview(input.graph),
	];

	FINDING_GROUPS.forEach((group, groupIndex) => {
		const findings = groupIndex === 0 ? differential : scanner;
		lines.push(group.heading, "", group.intro, "");
		if (findings.length === 0) lines.push(group.empty, "");
		findings.forEach((finding, i) => lines.push(...renderFindingBlock(finding, i)));
	});

	if (input.warnings && input.warnings.length > 0) {
		lines.push("## Warnings", "");
		for (const warn of input.warnings) {
			lines.push(`- ${warn}`);
		}
		lines.push("");
	}

	return lines.join("\n");
}
