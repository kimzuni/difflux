import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	isAttackSurfaceGraph,
	isEndpointNode,
	isScanConfig,
	isServiceNode,
	isTargetScope,
	isVerificationEvidence,
	isVulnerabilityFinding,
	validateScanConfig,
	VerificationEvidenceSchema,
} from "@/utils/index.ts";



describe("domain type guards", () => {
	const validScope = {
		rawTarget: "http://localhost:8080",
		allowedHosts: ["localhost"],
		allowedCidrs: ["127.0.0.1/32"],
		allowedPorts: [8080],
		allowSubdomains: false,
	};

	const validScanConfig = {
		target: "http://localhost:8080",
		scope: validScope,
		noAi: true,
		outputDir: "./difflux-output",
		cookies: ["session=abc"],
		headers: { "X-Test": "1" },
		concurrency: 5,
		timeoutMs: 10000,
	};

	const validService = {
		host: "localhost",
		port: 8080,
		protocol: "tcp" as const,
		service: "http",
		product: "nginx",
		version: "1.25.0",
		isHttp: true,
		scheme: "http" as const,
		technologies: ["nginx"],
	};

	const validEndpoint = {
		id: "ep-1",
		url: "http://localhost:8080/api/items?id=1",
		method: "GET" as const,
		path: "/api/items",
		queryParams: ["id"],
		formFields: [],
		headers: {},
		statusCode: 200,
		contentType: "application/json",
		authRequired: false,
		attackSurfaceScore: 75,
		tags: ["api"],
		source: "katana" as const,
	};

	const validEvidence = {
		baseline: {
			status: 200,
			bodyLength: 120,
			latencyMs: 15,
			structureHash: "abc123",
			headers: { "content-type": "application/json" },
		},
		probeRequest: {
			method: "GET" as const,
			url: "http://localhost:8080/api/items?id=1'",
			headers: {},
		},
		probeResponse: {
			status: 500,
			bodyLength: 240,
			latencyMs: 25,
			structureHash: "def456",
			headers: { "content-type": "text/plain" },
			bodySnippet: "SQL syntax error",
		},
		diff: {
			statusDelta: 300,
			lengthDelta: 120,
			latencyDeltaMs: 10,
			structureHashChanged: true,
			reflectionMatched: false,
			matchedIndicators: ["SQL syntax"],
		},
		curlCommand: "curl -sS 'http://localhost:8080/api/items?id=1%27'",
	};

	it("validates TargetScope and rejects invalid ports", () => {
		expect(isTargetScope(validScope)).toBe(true);
		expect(isTargetScope({ ...validScope, allowedPorts: [70000] })).toBe(false);
		expect(isTargetScope(null)).toBe(false);
	});

	it("validates ScanConfig via guard and validator", () => {
		expect(isScanConfig(validScanConfig)).toBe(true);
		expect(validateScanConfig(validScanConfig).ok).toBe(true);
		expect(validateScanConfig({ ...validScanConfig, concurrency: 0 }).ok).toBe(false);
		expect(validateScanConfig({ ...validScanConfig, timeoutMs: -1 }).ok).toBe(false);
	});

	it("validates ServiceNode, EndpointNode, and AttackSurfaceGraph", () => {
		expect(isServiceNode(validService)).toBe(true);
		expect(isEndpointNode(validEndpoint)).toBe(true);
		expect(isAttackSurfaceGraph({
			target: "http://localhost:8080",
			generatedAt: "2026-12-10T00:00:00.000Z",
			services: [validService],
			endpoints: [validEndpoint],
			technologies: ["nginx"],
			authContexts: [],
		})).toBe(true);
		expect(isEndpointNode({ ...validEndpoint, method: "INVALID" })).toBe(false);
	});

	it("validates VerificationEvidence and VulnerabilityFinding", () => {
		expect(isVerificationEvidence(validEvidence)).toBe(true);
		const evidence = { ...validEvidence, baselineRequest: validEvidence.probeRequest, verdict: { status: "Confirmed" as const, reason: "Captured differential indicator" } };
		expect(VerificationEvidenceSchema.parse(evidence)).toEqual(evidence);
		expect(isVerificationEvidence({ ...evidence, verdict: { status: "Unverified", reason: "unsupported" } })).toBe(false);
		expect(isVerificationEvidence({ ...evidence, verdict: { status: "Confirmed", reason: " " } })).toBe(false);
		expect(isVerificationEvidence({ ...evidence, baselineRequest: { method: "INVALID" } })).toBe(false);
		expect(isVulnerabilityFinding({
			id: "finding-1",
			title: "SQL Error Disclosure",
			severity: "high",
			status: "Confirmed",
			category: "sqli",
			endpointUrl: "http://localhost:8080/api/items",
			parameter: "id",
			description: "Differential response revealed SQL syntax error.",
			source: "heuristic",
			evidence: validEvidence,
			detectedAt: "2026-12-10T00:00:00.000Z",
		})).toBe(true);
	});
});
