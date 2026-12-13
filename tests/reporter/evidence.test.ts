import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	renderFindingEvidenceSection,
} from "@/reporter/index.ts";
import {
	type VulnerabilityFinding,
} from "@/types/index.ts";



function makeFinding(overrides: Partial<VulnerabilityFinding> = {}): VulnerabilityFinding {
	return {
		id: "f-1",
		title: "Sample Finding",
		severity: "medium",
		status: "Confirmed",
		category: "xss",
		endpointUrl: "http://app.local:8080/search?q=test",
		parameter: "q",
		description: "Sample finding description.",
		source: "heuristic",
		detectedAt: 1797033600000,
		...overrides,
	};
}



describe("renderFindingEvidenceSection", () => {
	it("renders verdict, baseline-vs-probe table, reflection, indicators, and copy-pasteable curl when full evidence is present", () => {
		const finding = makeFinding({
			evidence: {
				baselineRequest: { method: "GET", url: "http://app.local:8080/search?q=baseline", headers: {} },
				baseline: { status: 200, bodyLength: 100, latencyMs: 12, structureHash: "h1", headers: { "Content-Type": "text/html", "Content-Length": "100" }, bodySnippet: "baseline response" },
				probeRequest: { method: "GET", url: "http://app.local:8080/search?q=dfx%3Cb%3E1%3C%2Fb%3E", headers: {} },
				probeResponse: { status: 200, bodyLength: 118, latencyMs: 15, structureHash: "h2", headers: { "content-type": "text/html", "content-length": "118" }, bodySnippet: "legacy response excerpt" },
				contentType: "text/html",
				bodySnippet: "captured response excerpt",
				extracted: ["captured output line"],
				verificationCriteria: { pass: ["Captured evidence supports the finding"], fail: ["Same behavior in baseline"] },
				diff: {
					statusDelta: 0,
					lengthDelta: 18,
					latencyDeltaMs: 3,
					structureHashChanged: true,
					reflectionMatched: true,
					unencodedReflection: true,
					matchedIndicators: ["dfx<b>1</b>"],
				},
				verdict: {
					status: "Confirmed",
					reason: "Unencoded HTML-context canary reflected in response body.",
				},
				curlCommand: "curl -sS -i 'http://app.local:8080/search?q=dfx%3Cb%3E1%3C%2Fb%3E'",
			},
		});

		const output = renderFindingEvidenceSection(finding).join("\n");
		expect(output).toContain("**Captured Evidence & Baseline Diff:**");
		expect(output).toContain("- **Verdict**: `Confirmed` — Unencoded HTML-context canary reflected in response body.");
		expect(output).toContain("| Request | `GET http://app.local:8080/search?q=baseline` | `GET http://app.local:8080/search?q=dfx%3Cb%3E1%3C%2Fb%3E` | — |");
		expect(output).toContain("| HTTP Status | `200` | `200` | `0` |");
		expect(output).toContain("| Body Length | `100 B` | `118 B` | `+18 B` |");
		expect(output).toContain("| Latency | `12 ms` | `15 ms` | `+3 ms` |");
		expect(output).toContain("| Structure Hash | `h1` | `h2` | Changed |");
		expect(output).toContain("| Content-Type | `text/html` | `text/html` | — |");
		expect(output).toContain("Content-Length: 100");
		expect(output).toContain("content-length: 118");
		expect(output).toContain("```text\nbaseline response\n```");
		expect(output).toContain("```text\ncaptured response excerpt\n```");
		expect(output).not.toContain("legacy response excerpt");
		expect(output).toContain("**Extracted:**\n\n```text\ncaptured output line\n```");
		expect(output).toContain("**Verification Criteria (오탐 판별 기준):**");
		expect(output).toContain("- **Pass**: `Captured evidence supports the finding`");
		expect(output).toContain("- **Fail**: `Same behavior in baseline`");
		expect(output).toContain("- **Reflection**: unencoded HTML-context characters reflected");
		expect(output).toContain("- **Matched Indicators**: `dfx<b>1</b>`");
		expect(output).toContain("**Reproducible Command:**");
		expect(output).toContain("**Baseline:**\n\n```bash\ncurl -sS -i 'http://app.local:8080/search?q=baseline'\n```");
		expect(output).toContain("```bash\ncurl -sS -i 'http://app.local:8080/search?q=dfx%3Cb%3E1%3C%2Fb%3E'\n```");
	});

	it("adds a Request Body row carrying the actual body sent during the scan for non-GET probes", () => {
		const finding = makeFinding({
			evidence: {
				baselineRequest: { method: "POST", url: "http://app.local:8080/login", headers: {}, body: "user=guest&q=baseline" },
				baseline: { status: 200, bodyLength: 100, latencyMs: 10, structureHash: "h1", headers: {} },
				probeRequest: { method: "POST", url: "http://app.local:8080/login", headers: {}, body: "user=guest&q=dfx<b>1</b>" },
				probeResponse: { status: 200, bodyLength: 110, latencyMs: 11, structureHash: "h2", headers: {} },
				diff: { statusDelta: 0, lengthDelta: 10, latencyDeltaMs: 1, structureHashChanged: true, reflectionMatched: true, unencodedReflection: true, matchedIndicators: ["dfx<b>1</b>"] },
				curlCommand: "curl -sS -i -X POST 'http://app.local:8080/login' --data-raw 'user=guest&q=dfx<b>1</b>'",
			},
		});
		expect(renderFindingEvidenceSection(finding).join("\n")).toContain("| Request Body | `user=guest&q=baseline` | `user=guest&q=dfx<b>1</b>` | — |");

		const getOnly = renderFindingEvidenceSection(makeFinding({
			evidence: {
				baseline: { status: 200, bodyLength: 100, latencyMs: 10, structureHash: "h1", headers: {} },
				probeRequest: { method: "GET", url: "http://app.local:8080/search?q=dfx", headers: {} },
				probeResponse: { status: 200, bodyLength: 104, latencyMs: 10, structureHash: "h1", headers: {} },
				diff: { statusDelta: 0, lengthDelta: 4, latencyDeltaMs: 0, structureHashChanged: false, reflectionMatched: false, unencodedReflection: false, matchedIndicators: [] },
				curlCommand: "curl -sS -i 'http://app.local:8080/search?q=dfx'",
			},
		})).join("\n");
		expect(getOnly).not.toContain("| Request Body |");
	});

	it("summarizes legacy evidence without explicit verdict or baselineRequest across reflection, delta, and indicator cases", () => {
		const reflectedLegacy = makeFinding({
			status: "Suspected",
			evidence: {
				baseline: { status: 200, bodyLength: 100, latencyMs: 10, structureHash: "h1", headers: {} },
				probeRequest: { method: "GET", url: "http://app.local:8080/search?q=dfx1", headers: {} },
				probeResponse: { status: 200, bodyLength: 104, latencyMs: 10, structureHash: "h1", headers: {} },
				diff: {
					statusDelta: 0,
					lengthDelta: 4,
					latencyDeltaMs: 0,
					structureHashChanged: false,
					reflectionMatched: true,
					unencodedReflection: false,
					matchedIndicators: [],
				},
				curlCommand: "curl -sS -i 'http://app.local:8080/search?q=dfx1'",
			},
		});
		const reflectedOut = renderFindingEvidenceSection(reflectedLegacy).join("\n");
		expect(reflectedOut).toContain("- **Verdict**: `Suspected` — payload reflection");
		expect(reflectedOut).toContain("| Request | N/A | `GET http://app.local:8080/search?q=dfx1` | — |");
		expect(reflectedOut).toContain("| Structure Hash | `h1` | `h1` | Unchanged |");
		expect(reflectedOut).toContain("- **Reflection**: payload reflected (encoded or alphanumeric only)");
		expect(reflectedOut).toContain("Verification criteria were not captured");
		expect(reflectedOut).toContain("```bash\ncurl -sS -i 'http://app.local:8080/search?q=dfx1'\n```");

		const unencodedLegacy = makeFinding({
			evidence: {
				baseline: { status: 200, bodyLength: 100, latencyMs: 10, structureHash: "h1", headers: {} },
				probeRequest: { method: "GET", url: "http://app.local:8080/search?q=dfx", headers: {} },
				probeResponse: { status: 200, bodyLength: 100, latencyMs: 10, structureHash: "h1", headers: {} },
				diff: {
					statusDelta: 0,
					lengthDelta: 0,
					latencyDeltaMs: 0,
					structureHashChanged: false,
					reflectionMatched: true,
					unencodedReflection: true,
					matchedIndicators: [],
				},
				curlCommand: "curl -sS -i 'http://app.local:8080/search?q=dfx'",
			},
		});
		expect(renderFindingEvidenceSection(unencodedLegacy).join("\n")).toContain("unencoded HTML-context reflection");

		const lengthOnlyLegacy = makeFinding({
			status: "Suspected",
			evidence: {
				baseline: { status: 200, bodyLength: 100, latencyMs: 20, structureHash: "h1", headers: {} },
				probeRequest: { method: "GET", url: "http://app.local:8080/search?q=a", headers: {} },
				probeResponse: { status: 200, bodyLength: 85, latencyMs: 15, structureHash: "h1", headers: {} },
				diff: {
					statusDelta: 0,
					lengthDelta: -15,
					latencyDeltaMs: -5,
					structureHashChanged: false,
					reflectionMatched: false,
					matchedIndicators: [],
				},
				curlCommand: "curl -sS -i 'http://app.local:8080/search?q=a'",
			},
		});
		expect(renderFindingEvidenceSection(lengthOnlyLegacy).join("\n")).toContain("response length delta -15 B, latency delta -5 ms");
	});

	it("renders all three blocks without inventing commands or evidence for HTTP and non-HTTP findings", () => {
		const httpFinding = makeFinding({
			source: "nuclei",
			endpointUrl: "http://app.local:8080/admin",
			evidence: undefined,
		});
		const httpOut = renderFindingEvidenceSection(httpFinding).join("\n");
		expect(httpOut).toContain("**Captured Evidence & Baseline Diff:**");
		expect(httpOut).toContain("No response evidence or baseline comparison was captured.");
		expect(httpOut).toContain("**Verification Criteria (오탐 판별 기준):**");
		expect(httpOut).toContain("**Reproducible Command:**");
		expect(httpOut).toContain("No captured command is available for this finding.");
		expect(httpOut).not.toContain("```bash");

		const sshFinding = makeFinding({
			source: "nmap",
			category: "auth",
			endpointUrl: "192.168.56.114:22",
			evidence: undefined,
		});
		const sshOut = renderFindingEvidenceSection(sshFinding).join("\n");
		expect(sshOut).toContain("No response evidence or baseline comparison was captured.");
		expect(sshOut).toContain("No captured command is available for this finding.");
		expect(sshOut).not.toContain("```bash");
	});

	it("renders scanner tool evidence, its criteria, and every read-only command when no HTTP evidence exists", () => {
		const nucleiFinding = makeFinding({
			source: "nuclei",
			endpointUrl: "http://app.local/.bashrc",
			toolEvidence: {
				tool: "nuclei",
				checks: ["bash-config-exposure"],
				matcherName: "bashrc-body",
				status: 200,
				headers: { "Content-Type": "application/octet-stream" },
				request: "GET /.bashrc HTTP/1.1",
				output: "# ~/.bashrc: executed by bash",
				extracted: ["bash"],
				commands: ["curl 'http://app.local/.bashrc'", "nuclei -duc -id bash-config-exposure -u http://app.local/.bashrc"],
				verificationCriteria: { pass: ["Template reports a match"], fail: ["Same body on a non-existent path"] },
			},
		});
		const out = renderFindingEvidenceSection(nucleiFinding).join("\n");
		expect(out).toContain("- **Captured By**: `nuclei` `bash-config-exposure` (matcher: `bashrc-body`)");
		expect(out).toContain("- **Baseline**: Not captured; this is a scanner match without a differential baseline request.");
		expect(out).toContain("- **HTTP Status**: `200`");
		expect(out).toContain("**Key Response Headers:**\n\n```text\nContent-Type: application/octet-stream\n```");
		expect(out).toContain("**Captured Request (up to 250 characters):**\n\n```text\nGET /.bashrc HTTP/1.1\n```");
		expect(out).toContain("**Captured Output (up to 250 characters):**\n\n```text\n# ~/.bashrc: executed by bash\n```");
		expect(out).toContain("**Extracted:**\n\n```text\nbash\n```");
		expect(out).toContain("- **Pass**: `Template reports a match`");
		expect(out).toContain("- **Fail**: `Same body on a non-existent path`");
		expect(out).toContain("```bash\ncurl 'http://app.local/.bashrc'\n```\n\n```bash\nnuclei -duc -id bash-config-exposure");
		expect(out).not.toContain("No response evidence or baseline comparison was captured.");
		expect(out).not.toContain("No captured command is available");

		const ftpOut = renderFindingEvidenceSection(makeFinding({
			source: "nmap",
			endpointUrl: "10.0.0.5:21",
			toolEvidence: {
				tool: "nmap",
				checks: ["ftp-anon"],
				commands: ["nmap -Pn -p 21 --script ftp-anon 10.0.0.5"],
				verificationCriteria: { pass: ["Anonymous login allowed"], fail: ["FTP code 530"] },
			},
		})).join("\n");
		expect(ftpOut).toContain("- **Captured By**: `nmap` `ftp-anon`\n");
		expect(ftpOut).toContain("**Captured Output (up to 250 characters):**\n\nNot captured.");
		expect(ftpOut).not.toContain("HTTP Status");
		expect(ftpOut).not.toContain("Key Response Headers");
		expect(ftpOut).toContain("```bash\nnmap -Pn -p 21 --script ftp-anon 10.0.0.5\n```");
	});

	it("prefers captured HTTP evidence and its curl command over scanner tool evidence", () => {
		const base = makeFinding();
		const finding = makeFinding({
			reproduction: { method: "GET", url: base.endpointUrl, headers: {}, curlCommand: "curl -sS -i 'http://app.local:8080/search?q=test'" },
			toolEvidence: { tool: "nuclei", checks: ["x"], commands: ["nuclei -duc -id x -u http://app.local"], verificationCriteria: { pass: ["p"], fail: ["f"] } },
		});
		const out = renderFindingEvidenceSection(finding).join("\n");
		expect(out).toContain("curl -sS -i");
		expect(out).not.toContain("nuclei -duc -id x");
	});

	it("falls back per block for partial evidence and never mixes scanner output into captured HTTP evidence", () => {
		const bare = { status: 200, bodyLength: 0, latencyMs: 5, structureHash: "h", headers: {} };
		const partial = renderFindingEvidenceSection(makeFinding({
			evidence: {
				baseline: bare,
				probeRequest: { method: "GET", url: "http://app.local:8080/search?q=dfx", headers: {} },
				probeResponse: bare,
				diff: { statusDelta: 0, lengthDelta: 0, latencyDeltaMs: 0, structureHashChanged: false, reflectionMatched: false, matchedIndicators: [] },
				curlCommand: "curl -sS -i 'http://app.local:8080/search?q=dfx'",
			},
			toolEvidence: {
				tool: "nuclei",
				checks: ["scanner-only"],
				output: "scanner output",
				commands: ["nuclei -duc -id scanner-only -u http://app.local:8080"],
				verificationCriteria: { pass: ["scanner pass"], fail: ["scanner fail"] },
			},
		})).join("\n");
		expect(partial).toContain("**Baseline Response Headers:**\n\nNot captured.");
		expect(partial).toContain("**Probe Body Snippet (up to 250 characters):**\n\nNot captured.");
		expect(partial).toContain("| Content-Type | N/A | N/A | — |");
		expect(partial).toContain("Verification criteria were not captured; review the recorded evidence.");
		expect(partial).toContain("```bash\ncurl -sS -i 'http://app.local:8080/search?q=dfx'\n```");
		expect(partial).not.toContain("Captured By");
		expect(partial).not.toContain("scanner output");
		expect(partial).not.toContain("scanner pass");
		expect(partial).not.toContain("nuclei -duc");

		const commandless = renderFindingEvidenceSection(makeFinding({
			source: "nmap",
			endpointUrl: "10.0.0.5:22",
			toolEvidence: { tool: "nmap", checks: ["banner"], headers: {}, commands: [], verificationCriteria: { pass: ["p"], fail: ["f"] } },
		})).join("\n");
		expect(commandless).not.toContain("Key Response Headers");
		expect(commandless).not.toContain("Captured Request");
		expect(commandless).toContain("No captured command is available for this finding.");
		expect(commandless).not.toContain("```bash");
	});

	it("preserves the stored reproduction command with its method, headers, query, and body", () => {
		const curlCommand = "curl -sS -i -X POST -H 'X-Audit: review' --data-raw 'view=summary&limit=2' 'https://app.test/search?q=sample&lang=ko'";
		const finding = makeFinding({
			reproduction: { method: "POST", url: "https://app.test/search?q=sample&lang=ko", headers: { "X-Audit": "review" }, body: "view=summary&limit=2", curlCommand },
		});
		const output = renderFindingEvidenceSection(finding).join("\n");
		expect(output).toContain(`\`\`\`bash\n${curlCommand}\n\`\`\``);
		expect(output).toContain("No response evidence or baseline comparison was captured.");
	});

	it("bounds legacy snippets and contains embedded Markdown fences without mutating evidence", () => {
		const snapshot = { status: 200, bodyLength: 300, latencyMs: 1, structureHash: "plain", headers: {}, bodySnippet: "baseline\n```\n<div>captured</div>" };
		const finding = makeFinding({
			evidence: {
				baseline: snapshot,
				probeRequest: { method: "GET", url: "https://app.test/health?q=a|b", headers: {} },
				probeResponse: { ...snapshot, bodySnippet: "a".repeat(250) + "TRUNCATED" },
				diff: { statusDelta: 0, lengthDelta: 0, latencyDeltaMs: 0, structureHashChanged: false, reflectionMatched: false, matchedIndicators: [] },
				extracted: ["line\n````\nplain"],
				verificationCriteria: { pass: ["literal `marker` | preserved"], fail: ["unchanged"] },
				curlCommand: "curl 'https://app.test/health?q=a|b'",
			},
		});
		const before = structuredClone(finding);
		const output = renderFindingEvidenceSection(finding).join("\n");
		expect(output).toContain("````text\nbaseline\n```\n<div>captured</div>\n````");
		expect(output).toContain("`````text\nline\n````\nplain\n`````");
		expect(output).toContain("```text\n" + "a".repeat(250) + "\n```");
		expect(output).not.toContain("TRUNCATED");
		expect(output).toContain("`GET https://app.test/health?q=a\\|b`");
		expect(output).toContain("- **Pass**: ``literal `marker` | preserved``");
		expect(finding).toEqual(before);
	});
});
