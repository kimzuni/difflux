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
		detectedAt: "2026-12-12T00:00:00.000Z",
		...overrides,
	};
}



describe("renderFindingEvidenceSection", () => {
	it("renders verdict, baseline-vs-probe table, reflection, indicators, and copy-pasteable curl when full evidence is present", () => {
		const finding = makeFinding({
			evidence: {
				baselineRequest: { method: "GET", url: "http://app.local:8080/search?q=baseline", headers: {} },
				baseline: { status: 200, bodyLength: 100, latencyMs: 12, structureHash: "h1", headers: {} },
				probeRequest: { method: "GET", url: "http://app.local:8080/search?q=dfx%3Cb%3E1%3C%2Fb%3E", headers: {} },
				probeResponse: { status: 200, bodyLength: 118, latencyMs: 15, structureHash: "h2", headers: {} },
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
		expect(output).toContain("**Differential Verification Evidence:**");
		expect(output).toContain("- **Verdict**: `Confirmed` — Unencoded HTML-context canary reflected in response body.");
		expect(output).toContain("| Request | `GET http://app.local:8080/search?q=baseline` | `GET http://app.local:8080/search?q=dfx%3Cb%3E1%3C%2Fb%3E` | — |");
		expect(output).toContain("| HTTP Status | `200` | `200` | `0` |");
		expect(output).toContain("| Body Length | `100 B` | `118 B` | `+18 B` |");
		expect(output).toContain("| Latency | `12 ms` | `15 ms` | `+3 ms` |");
		expect(output).toContain("| Structure Hash | `h1` | `h2` | Changed |");
		expect(output).toContain("- **Reflection**: unencoded HTML-context characters reflected");
		expect(output).toContain("- **Matched Indicators**: `dfx<b>1</b>`");
		expect(output).toContain("1. Send the baseline request (`curl -sS -i 'http://app.local:8080/search?q=baseline'`)");
		expect(output).toContain("2. Run the verification `curl` command below");
		expect(output).toContain("```bash\ncurl -sS -i 'http://app.local:8080/search?q=dfx%3Cb%3E1%3C%2Fb%3E'\n```");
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
		expect(reflectedOut).toContain("1. Run the verification `curl` command below and verify the response matches HTTP `200`");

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

	it("renders read-only HTTP curl fallback and non-HTTP service inspection instructions when evidence is absent", () => {
		const httpFinding = makeFinding({
			source: "nuclei",
			endpointUrl: "http://app.local:8080/admin",
			evidence: undefined,
		});
		const httpOut = renderFindingEvidenceSection(httpFinding).join("\n");
		expect(httpOut).toContain("**Manual Reproduction:**");
		expect(httpOut).toContain("```bash\ncurl -sS -i 'http://app.local:8080/admin'\n```");

		const sshFinding = makeFinding({
			source: "nmap",
			category: "auth",
			endpointUrl: "192.168.56.114:22",
			evidence: undefined,
		});
		const sshOut = renderFindingEvidenceSection(sshFinding).join("\n");
		expect(sshOut).toContain("- Inspect service `192.168.56.114:22` directly and confirm the `nmap` finding.");
		expect(sshOut).not.toContain("```bash");
	});
});
