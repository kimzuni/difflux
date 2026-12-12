import {
	type VerificationEvidence,
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	buildCurlCommand,
} from "@/verifier/index.ts";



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
	const baseReqCell = baselineRequest ? `\`${baselineRequest.method} ${baselineRequest.url}\`` : "N/A";
	const probeReqCell = `\`${probeRequest.method} ${probeRequest.url}\``;
	const structureDelta = diff.structureHashChanged ? "Changed" : "Unchanged";

	return [
		"| Metric | Baseline | Probe | Delta |",
		"| --- | --- | --- | --- |",
		`| Request | ${baseReqCell} | ${probeReqCell} | — |`,
		`| HTTP Status | \`${baseline.status}\` | \`${probeResponse.status}\` | \`${formatSignedDelta(diff.statusDelta)}\` |`,
		`| Body Length | \`${baseline.bodyLength} B\` | \`${probeResponse.bodyLength} B\` | \`${formatSignedDelta(diff.lengthDelta, "B")}\` |`,
		`| Latency | \`${baseline.latencyMs} ms\` | \`${probeResponse.latencyMs} ms\` | \`${formatSignedDelta(diff.latencyDeltaMs, "ms")}\` |`,
		`| Structure Hash | \`${baseline.structureHash}\` | \`${probeResponse.structureHash}\` | ${structureDelta} |`,
	];
}

function renderEvidenceReproduction(evidence: VerificationEvidence): string[] {
	const { baselineRequest, baseline, probeResponse, diff, curlCommand } = evidence;
	const lines: string[] = ["", "**Manual Reproduction:**", ""];

	if (baselineRequest) {
		const baselineCurl = buildCurlCommand(baselineRequest);
		lines.push(`1. Send the baseline request (\`${baselineCurl}\`) and note the reference response (HTTP \`${baseline.status}\`, \`${baseline.bodyLength} B\`).`);
		lines.push(`2. Run the verification \`curl\` command below and compare the probe response (HTTP \`${probeResponse.status}\`, \`${probeResponse.bodyLength} B\`, delta \`${formatSignedDelta(diff.lengthDelta, "B")}\`).`);
	} else {
		lines.push(`1. Run the verification \`curl\` command below and verify the response matches HTTP \`${probeResponse.status}\` (\`${probeResponse.bodyLength} B\`, baseline HTTP \`${baseline.status}\`).`);
	}

	lines.push(
		"",
		"**Reproducible curl:**",
		"",
		"```bash",
		curlCommand,
		"```",
	);
	return lines;
}

function renderFallbackReproduction(finding: VulnerabilityFinding): string[] {
	if (/^https?:\/\//i.test(finding.endpointUrl)) {
		const sampleCurl = buildCurlCommand({ method: "GET", url: finding.endpointUrl, headers: {} });
		return [
			"",
			"**Manual Reproduction:**",
			"",
			`1. Run the read-only \`curl\` command below against \`${finding.endpointUrl}\` and inspect the response headers/body for the reported \`${finding.source}\` finding.`,
			"",
			"**Reproducible curl:**",
			"",
			"```bash",
			sampleCurl,
			"```",
		];
	}

	return [
		"",
		"**Manual Reproduction:**",
		"",
		`- Inspect service \`${finding.endpointUrl}\` directly and confirm the \`${finding.source}\` finding.`,
	];
}

/** Renders the differential evidence table, verdict rationale, and copy-pasteable reproduction section for a finding. */
export function renderFindingEvidenceSection(finding: VulnerabilityFinding): string[] {
	const evidence = finding.evidence;
	if (!evidence) {
		return renderFallbackReproduction(finding);
	}

	const verdictStatus = evidence.verdict?.status ?? finding.status;
	const verdictReason = evidence.verdict?.reason ?? summarizeLegacyVerdictReason(evidence);
	const lines: string[] = [
		"",
		"**Differential Verification Evidence:**",
		"",
		`- **Verdict**: \`${verdictStatus}\` — ${verdictReason}`,
		"",
		...renderComparisonTable(evidence),
	];

	if (evidence.diff.reflectionMatched) {
		const reflectionDetail = evidence.diff.unencodedReflection
			? "unencoded HTML-context characters reflected"
			: "payload reflected (encoded or alphanumeric only)";
		lines.push("", `- **Reflection**: ${reflectionDetail}`);
	}
	if (evidence.diff.matchedIndicators.length > 0) {
		if (!evidence.diff.reflectionMatched) lines.push("");
		lines.push(`- **Matched Indicators**: ${evidence.diff.matchedIndicators.map((m) => `\`${m}\``).join(", ")}`);
	}

	lines.push(...renderEvidenceReproduction(evidence));
	return lines;
}
