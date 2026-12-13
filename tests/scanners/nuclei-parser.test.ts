import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	parseNucleiJsonl,
} from "@/scanners/index.ts";
import {
	VulnerabilityFindingSchema,
} from "@/utils/index.ts";



const SAMPLE_NUCLEI_JSONL = [
	JSON.stringify({
		"template-id": "nginx-version-exposure",
		"info": {
			name: "Nginx Version Disclosure",
			severity: "low",
			description: "Server header exposes nginx version.",
			remediation: "Set server_tokens off in nginx.conf.",
			tags: ["nginx", "misconfig", "exposure"],
		},
		"host": "http://app.local:8080",
		"matched-at": "http://app.local:8080/",
		"extracted-results": ["nginx/1.25.4"],
		"timestamp": "2026-12-11T00:00:00.000Z",
	}),
	JSON.stringify({
		"template-id": "custom-reflected-xss",
		"info": {
			name: "Reflected XSS in Search",
			severity: "high",
			tags: "xss,generic",
		},
		"matched-at": "http://app.local:8080/search?q=test",
		"timestamp": "2026-12-11T00:00:01.000Z",
	}),
	"{malformed jsonl line",
].join("\n");

const HTTP_EXPOSURE_LINE = JSON.stringify({
	"template-id": "bash-config-exposure",
	"info": { name: "Bash Config Exposure", severity: "medium", tags: ["exposure", "config"] },
	"type": "http",
	"matched-at": "http://192.168.56.130/.bashrc",
	"matcher-name": "bashrc-body",
	"request": "GET /.bashrc HTTP/1.1\r\nHost: 192.168.56.130\r\nAccept: */*\r\n\r\n",
	"response": `HTTP/1.1 200 OK\r\nConnection: close\r\ncontent-length: 3771\r\nContent-Type: application/octet-stream\r\n\r\n# ~/.bashrc: executed by bash\u0007\n${"x".repeat(400)}`,
	"curl-command": "curl -X 'GET' -H 'Accept: */*' 'http://192.168.56.130/.bashrc'",
	"timestamp": "2026-12-12T00:00:00.000Z",
});

const NETWORK_LINE = JSON.stringify({
	"template-id": "mysql-info",
	"info": { name: "MySQL Info - Enumeration", severity: "info", tags: ["network", "mysql"] },
	"type": "javascript",
	"host": "192.168.56.130",
	"matched-at": "192.168.56.130:3306",
	"extracted-results": ["Version: ", "Transport: tcp"],
	"request": "var m = require(\"nuclei/mysql\");",
	"response": "{\n  \"Protocol\": \"mysql\",\n  \"Transport\": \"tcp\"\n}",
	"timestamp": "2026-12-12T00:00:01.000Z",
});



describe("parseNucleiJsonl", () => {
	it("parses Nuclei JSONL lines into VulnerabilityFinding entries and skips malformed lines", () => {
		const findings = parseNucleiJsonl(SAMPLE_NUCLEI_JSONL);
		expect(findings).toHaveLength(2);

		const first = findings[0];
		expect(first?.id).toBe("nuclei:nginx-version-exposure:1");
		expect(first?.severity).toBe("low");
		expect(first?.status).toBe("Confirmed");
		expect(first?.category).toBe("misconfig");
		expect(first?.source).toBe("nuclei");
		expect(first?.description).toContain("nginx/1.25.4");
		expect(first?.remediation).toBe("Set server_tokens off in nginx.conf.");
		expect(first?.toolEvidence?.extracted).toEqual(["nginx/1.25.4"]);

		const second = findings[1];
		expect(second?.severity).toBe("high");
		expect(second?.category).toBe("xss");
		expect(second?.endpointUrl).toBe("http://app.local:8080/search?q=test");
		expect(second?.toolEvidence?.commands).toEqual(["nuclei -duc -id custom-reflected-xss -u 'http://app.local:8080/search?q=test'"]);

		const generic = parseNucleiJsonl(JSON.stringify({
			"template-id": "generic-cve",
			"info": { name: "Generic CVE", severity: "bogus", tags: ["cve"] },
			"host": "http://app.local:8080",
		}));
		expect(generic[0]?.category).toBe("nuclei");
		expect(generic[0]?.severity).toBe("info");
		expect(parseNucleiJsonl(JSON.stringify({ "template-id": "no-target", "info": { name: "No Target" } }))).toEqual([]);
	});

	it("preserves HTTP curl-command, request, key headers, and a bounded sanitized body snippet", () => {
		const [finding] = parseNucleiJsonl(HTTP_EXPOSURE_LINE);
		const evidence = finding?.toolEvidence;
		expect(evidence?.tool).toBe("nuclei");
		expect(evidence?.checks).toEqual(["bash-config-exposure"]);
		expect(evidence?.matcherName).toBe("bashrc-body");
		expect(evidence?.status).toBe(200);
		expect(evidence?.headers).toEqual({ "Content-Type": "application/octet-stream", "Content-Length": "3771" });
		expect(evidence?.request).toBe("GET /.bashrc HTTP/1.1\nHost: 192.168.56.130\nAccept: */*");
		expect(evidence?.output?.startsWith("# ~/.bashrc: executed by bash\n")).toBe(true);
		expect(evidence?.output).toHaveLength(250);
		expect(evidence?.commands).toEqual([
			"curl -X 'GET' -H 'Accept: */*' 'http://192.168.56.130/.bashrc'",
			"nuclei -duc -id bash-config-exposure -u http://192.168.56.130/.bashrc",
		]);
		expect(evidence?.verificationCriteria.pass.join(" ")).toContain("matcher: bashrc-body");
		expect(evidence?.verificationCriteria.pass.join(" ")).toContain("HTTP 200");
		expect(evidence?.verificationCriteria.fail.join(" ")).toContain("soft 404");
		expect(finding?.evidence).toBeUndefined();
		expect(finding?.reproduction).toBeUndefined();
		expect(VulnerabilityFindingSchema.parse(JSON.parse(JSON.stringify(finding)))).toEqual(finding!);
	});

	it("keeps non-HTTP responses as raw output with a -nh re-run command and no HTTP-only criteria", () => {
		const [finding] = parseNucleiJsonl(NETWORK_LINE);
		const evidence = finding?.toolEvidence;
		expect(evidence?.status).toBeUndefined();
		expect(evidence?.headers).toBeUndefined();
		expect(evidence?.output).toContain("\"Protocol\": \"mysql\"");
		expect(evidence?.extracted).toEqual(["Version: ", "Transport: tcp"]);
		expect(evidence?.commands).toEqual(["nuclei -duc -nh -id mysql-info -u 192.168.56.130:3306"]);
		expect(evidence?.verificationCriteria.pass).toEqual([
			"Re-running nuclei template mysql-info reports a match at 192.168.56.130:3306",
			"Captured output includes the extracted value(s): Version: , Transport: tcp",
		]);
		expect(evidence?.verificationCriteria.fail).toEqual(["Re-running nuclei template mysql-info reports no match"]);
	});

	it("handles header-only HTTP responses and lines without raw request or response", () => {
		const [headerOnly] = parseNucleiJsonl(JSON.stringify({
			"template-id": "head-check",
			"info": { name: "Head Check" },
			"matched-at": "https://app.local/",
			"response": "HTTP/2 403 Forbidden\nServer: nginx",
		}));
		expect(headerOnly?.toolEvidence?.status).toBe(403);
		expect(headerOnly?.toolEvidence?.headers).toBeUndefined();
		expect(headerOnly?.toolEvidence?.output).toBeUndefined();

		const [bare] = parseNucleiJsonl(JSON.stringify({ "template-id": "bare", "info": { name: "Bare" }, "host": "10.0.0.5:21" }));
		expect(bare?.toolEvidence).toEqual({
			tool: "nuclei",
			checks: ["bare"],
			commands: ["nuclei -duc -nh -id bare -u 10.0.0.5:21"],
			verificationCriteria: {
				pass: ["Re-running nuclei template bare reports a match at 10.0.0.5:21"],
				fail: ["Re-running nuclei template bare reports no match"],
			},
		});
	});

	it("extracts CVE/CWE/CVSS classification metadata, normalizing array and string id forms", () => {
		const [finding] = parseNucleiJsonl(JSON.stringify({
			"template-id": "CVE-2021-41773",
			"info": {
				name: "Apache 2.4.49 Path Traversal",
				severity: "high",
				classification: { "cve-id": ["CVE-2021-41773"], "cwe-id": "CWE-22", "cvss-score": 7.5 },
			},
			"host": "http://app.local/",
			"matched-at": "http://app.local/cgi-bin",
		}));
		expect(finding?.classification).toEqual({ cveIds: ["CVE-2021-41773"], cweIds: ["CWE-22"], cvssScore: 7.5 });
	});

	it("omits classification when the template carries no CVE/CWE/CVSS metadata", () => {
		const [emptyClass] = parseNucleiJsonl(JSON.stringify({
			"template-id": "misc",
			"info": { name: "Misc", classification: { "cve-id": null, "cwe-id": [] } },
			"host": "http://app.local/",
			"matched-at": "http://app.local/x",
		}));
		expect(emptyClass?.classification).toBeUndefined();

		const [noClass] = parseNucleiJsonl(JSON.stringify({ "template-id": "plain", "info": { name: "Plain" }, "matched-at": "http://app.local/y" }));
		expect(noClass?.classification).toBeUndefined();
	});
});
