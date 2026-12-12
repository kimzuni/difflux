import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	AttackSurfaceGraphSchema,
	ExploitHypothesisSchema,
	ExploitStepSchema,
	LLMPlanResponseSchema,
	ScanConfigSchema,
	TargetScopeSchema,
	VulnerabilityFindingSchema,
} from "@/utils/index.ts";



describe("Zod runtime domain schemas", () => {
	it("validates TargetScopeSchema and ScanConfigSchema constraints", () => {
		const scope = {
			rawTarget: "http://localhost:8080",
			allowedHosts: ["localhost"],
			allowedCidrs: [],
			allowedPorts: [8080],
			allowSubdomains: false,
		};
		expect(TargetScopeSchema.safeParse(scope).success).toBe(true);
		expect(TargetScopeSchema.safeParse({ ...scope, allowedPorts: [0] }).success).toBe(false);

		expect(ScanConfigSchema.safeParse({
			target: "http://localhost:8080",
			scope,
			noAi: true,
			outputDir: "./out",
			cookies: [],
			headers: {},
			concurrency: 5,
			timeoutMs: 10000,
		}).success).toBe(true);
		expect(ScanConfigSchema.safeParse({ target: "   " }).success).toBe(false);
	});

	it("validates AttackSurfaceGraphSchema, VulnerabilityFindingSchema, and LLMPlanResponseSchema", () => {
		expect(AttackSurfaceGraphSchema.safeParse({
			target: "http://localhost:8080",
			generatedAt: "2026-12-11T00:00:00.000Z",
			services: [],
			endpoints: [],
			technologies: [],
			authContexts: [],
		}).success).toBe(true);

		expect(VulnerabilityFindingSchema.safeParse({
			id: "f-1",
			title: "Test",
			severity: "medium",
			status: "Confirmed",
			category: "ssti",
			endpointUrl: "http://localhost:8080/",
			description: "desc",
			source: "heuristic",
			detectedAt: "2026-12-11T00:00:00.000Z",
		}).success).toBe(true);

		expect(ExploitHypothesisSchema.safeParse({
			title: "Probe",
			category: "xss",
			severity: "low",
			targetEndpoint: "http://localhost:8080/",
			rationale: "why",
			steps: [{ name: "s1", method: "GET", url: "http://localhost:8080/" }],
			expectedIndicators: [],
		}).success).toBe(true);

		expect(LLMPlanResponseSchema.safeParse({ hypotheses: [] }).success).toBe(true);
	});

	it("rejects mutating methods in LLM steps before execution", () => {
		const step = { name: "read", method: "GET", url: "https://app.test/health" };
		for (const method of ["PUT", "PATCH", "DELETE"]) {
			expect(ExploitStepSchema.safeParse({ ...step, method }).success).toBe(false);
		}
		for (const method of ["GET", "HEAD", "OPTIONS", "POST"]) {
			expect(ExploitStepSchema.safeParse({ ...step, method }).success).toBe(true);
		}
	});

	it("normalizes null optional fields in LLM plan hypotheses and steps", () => {
		const parsed = LLMPlanResponseSchema.safeParse({
			hypotheses: [{
				title: "Probe with nullable optional fields",
				category: "misconfig",
				severity: "low",
				targetEndpoint: "http://localhost:8080/",
				parameter: null,
				rationale: "Check endpoint",
				steps: [{
					name: "s1",
					method: "GET",
					url: "http://localhost:8080/",
					headers: null,
					body: null,
					extract: null,
				}],
				expectedIndicators: null,
			}],
		});
		expect(parsed.success).toBe(true);
		if (parsed.success) {
			const h = parsed.data.hypotheses[0]!;
			expect(h.parameter).toBeUndefined();
			expect(h.expectedIndicators).toEqual([]);
			expect(h.steps[0]?.headers).toBeUndefined();
			expect(h.steps[0]?.body).toBeUndefined();
			expect(h.steps[0]?.extract).toBeUndefined();
		}
	});
});
