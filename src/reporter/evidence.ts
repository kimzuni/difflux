import {
	type HttpResponseSnapshot,
	type ToolEvidence,
	type VerificationCriteria,
	type VerificationEvidence,
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	getHeaderCaseInsensitive,
} from "@/utils/index.ts";
import {
	buildCurlCommand,
} from "@/verifier/index.ts";



function codeBlock(value: string, language = "text"): string[] {
	const fence = "`".repeat(Array.from(value.matchAll(/`+/g)).reduce((size, match) => Math.max(size, match[0].length + 1), 3));
	return [`${fence}${language}`, value, fence];
}

function inlineCode(value: string, inTable = false): string {
	const fence = "`".repeat(Array.from(value.matchAll(/`+/g)).reduce((size, match) => Math.max(size, match[0].length + 1), 1));
	const normalized = value.replace(/\r?\n/g, " ");
	const text = inTable ? normalized.replace(/\|/g, "\\|") : normalized;
	const padding = text.startsWith("`") || text.endsWith("`") ? " " : "";
	return `${fence}${padding}${text}${padding}${fence}`;
}

function formatSignedDelta(value: number, unit = ""): string {
	const suffix = unit ? ` ${unit}` : "";
	if (value > 0) return `+${value}${suffix}`;
	return `${value}${suffix}`;
}

function summarizeLegacyVerdictReason(evidence: VerificationEvidence): string {
	const { diff } = evidence;
	const reasons: string[] = [];
	if (diff.matchedIndicators.length > 0) {
		reasons.push(`matched indicators (${diff.matchedIndicators.join(", ")})`);
	}
	if (diff.reflectionMatched) {
		reasons.push(diff.unencodedReflection ? "unencoded HTML-context reflection" : "payload reflection");
	}
	if (diff.statusDelta !== 0) {
		reasons.push(`HTTP status changed (${evidence.baseline.status} -> ${evidence.probeResponse.status})`);
	}
	if (diff.structureHashChanged) {
		reasons.push("response structure changed");
	}
	if (reasons.length === 0) {
		reasons.push(`response length delta ${formatSignedDelta(diff.lengthDelta, "B")}, latency delta ${formatSignedDelta(diff.latencyDeltaMs, "ms")}`);
	}
	return reasons.join("; ");
}

function renderComparisonTable(evidence: VerificationEvidence): string[] {
	const { baselineRequest, baseline, probeRequest, probeResponse, diff } = evidence;
	const baseReqCell = baselineRequest ? inlineCode(`${baselineRequest.method} ${baselineRequest.url}`, true) : "N/A";
	const probeReqCell = inlineCode(`${probeRequest.method} ${probeRequest.url}`, true);
	const structureDelta = diff.structureHashChanged ? "Changed" : "Unchanged";
	const baselineType = getHeaderCaseInsensitive(baseline.headers, "content-type");
	const probeType = evidence.contentType ?? getHeaderCaseInsensitive(probeResponse.headers, "content-type");
	const bodyCell = (body?: string): string => (body ? inlineCode(body.slice(0, 250), true) : "N/A");
	const hasRequestBody = Boolean(baselineRequest?.body) || Boolean(probeRequest.body);

	return [
		"| Metric | Baseline | Probe | Delta |",
		"| --- | --- | --- | --- |",
		`| Request | ${baseReqCell} | ${probeReqCell} | — |`,
		...(hasRequestBody ? [`| Request Body | ${bodyCell(baselineRequest?.body)} | ${bodyCell(probeRequest.body)} | — |`] : []),
		`| HTTP Status | \`${baseline.status}\` | \`${probeResponse.status}\` | \`${formatSignedDelta(diff.statusDelta)}\` |`,
		`| Content-Type | ${baselineType === undefined ? "N/A" : inlineCode(baselineType, true)} | ${probeType === undefined ? "N/A" : inlineCode(probeType, true)} | — |`,
		`| Body Length | \`${baseline.bodyLength} B\` | \`${probeResponse.bodyLength} B\` | \`${formatSignedDelta(diff.lengthDelta, "B")}\` |`,
		`| Latency | \`${baseline.latencyMs} ms\` | \`${probeResponse.latencyMs} ms\` | \`${formatSignedDelta(diff.latencyDeltaMs, "ms")}\` |`,
		`| Structure Hash | \`${baseline.structureHash}\` | \`${probeResponse.structureHash}\` | ${structureDelta} |`,
	];
}

function renderSnapshot(label: string, snapshot: HttpResponseSnapshot, snippet = snapshot.bodySnippet): string[] {
	const headers = Object.entries(snapshot.headers).map(([name, value]) => `${name}: ${value}`).join("\n");
	return [
		"",
		`**${label} Response Headers:**`,
		"",
		...(headers ? codeBlock(headers) : ["Not captured."]),
		"",
		`**${label} Body Snippet (up to 250 characters):**`,
		"",
		...(snippet === undefined ? ["Not captured."] : codeBlock(snippet.slice(0, 250))),
	];
}

function renderCriteria(criteria?: VerificationCriteria): string[] {
	const lines = ["", "**Verification Criteria (오탐 판별 기준):**", ""];
	if (!criteria) return [...lines, "Verification criteria were not captured; review the recorded evidence."];
	lines.push(...criteria.pass.map((condition) => `- **Pass**: ${inlineCode(condition)}`));
	lines.push(...criteria.fail.map((condition) => `- **Fail**: ${inlineCode(condition)}`));
	return lines;
}

function renderReproduction(finding: VulnerabilityFinding): string[] {
	const lines = ["", "**Reproducible Command:**", ""];
	const baselineRequest = finding.evidence?.baselineRequest;
	if (baselineRequest) lines.push("**Baseline:**", "", ...codeBlock(buildCurlCommand(baselineRequest), "bash"), "");
	const command = finding.reproduction?.curlCommand ?? finding.evidence?.curlCommand;
	const toolCommands = finding.toolEvidence?.commands ?? [];
	if (command) lines.push("**Probe:**", "", ...codeBlock(command, "bash"));
	else if (toolCommands.length > 0) {
		toolCommands.forEach((toolCommand, index) => {
			if (index > 0) lines.push("");
			lines.push(...codeBlock(toolCommand, "bash"));
		});
	} else lines.push("No captured command is available for this finding.");
	return lines;
}

function renderToolEvidence(evidence: ToolEvidence): string[] {
	const matcher = evidence.matcherName ? ` (matcher: ${inlineCode(evidence.matcherName)})` : "";
	const lines = [
		`- **Captured By**: \`${evidence.tool}\` ${evidence.checks.map((check) => inlineCode(check)).join(", ")}${matcher}`,
		"- **Baseline**: Not captured; this is a scanner match without a differential baseline request.",
	];
	if (evidence.status !== undefined) lines.push(`- **HTTP Status**: \`${evidence.status}\``);
	const headers = Object.entries(evidence.headers ?? {}).map(([name, value]) => `${name}: ${value}`).join("\n");
	if (headers) lines.push("", "**Key Response Headers:**", "", ...codeBlock(headers));
	if (evidence.request) lines.push("", "**Captured Request (up to 250 characters):**", "", ...codeBlock(evidence.request));
	lines.push("", "**Captured Output (up to 250 characters):**", "", ...(evidence.output ? codeBlock(evidence.output) : ["Not captured."]));
	if (evidence.extracted?.length) lines.push("", "**Extracted:**", "", ...codeBlock(evidence.extracted.join("\n")));
	return lines;
}

/** Renders captured evidence, stored review criteria, and recorded commands without inventing missing data. */
export function renderFindingEvidenceSection(finding: VulnerabilityFinding): string[] {
	const evidence = finding.evidence;
	const lines: string[] = ["", "**Captured Evidence & Baseline Diff:**", ""];
	if (!evidence) {
		const toolEvidence = finding.toolEvidence;
		const body = toolEvidence ? renderToolEvidence(toolEvidence) : ["No response evidence or baseline comparison was captured."];
		return [...lines, ...body, ...renderCriteria(toolEvidence?.verificationCriteria), ...renderReproduction(finding)];
	}

	const verdictStatus = evidence.verdict?.status ?? finding.status;
	const verdictReason = evidence.verdict?.reason ?? summarizeLegacyVerdictReason(evidence);
	lines.push(
		`- **Verdict**: \`${verdictStatus}\` — ${verdictReason}`,
		"",
		...renderComparisonTable(evidence),
		...renderSnapshot("Baseline", evidence.baseline),
		...renderSnapshot("Probe", evidence.probeResponse, evidence.bodySnippet),
	);
	if (evidence.extracted?.length) lines.push("", "**Extracted:**", "", ...codeBlock(evidence.extracted.join("\n")));

	if (evidence.diff.reflectionMatched) {
		const reflectionDetail = evidence.diff.unencodedReflection
			? "unencoded HTML-context characters reflected"
			: "payload reflected (encoded or alphanumeric only)";
		lines.push("", `- **Reflection**: ${reflectionDetail}`);
	}
	if (evidence.diff.matchedIndicators.length > 0) {
		if (!evidence.diff.reflectionMatched) lines.push("");
		lines.push(`- **Matched Indicators**: ${evidence.diff.matchedIndicators.map((indicator) => inlineCode(indicator)).join(", ")}`);
	}

	lines.push(...renderCriteria(evidence.verificationCriteria), ...renderReproduction(finding));
	return lines;
}
