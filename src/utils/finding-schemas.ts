import {
	z,
} from "zod";

import {
	type DifferentialMetrics,
	type FindingReproduction,
	type HttpRequestSpec,
	type HttpResponseSnapshot,
	type ToolEvidence,
	type VerificationCriteria,
	type VerificationEvidence,
	type VulnerabilityFinding,
} from "@/types/index.ts";



const nonEmptyString = z.string().refine((s) => s.trim().length > 0, "Expected non-empty string");
const stringRecord = z.record(z.string(), z.string());

/** HTTP methods accepted by captured request and graph schemas. */
export const HttpMethodSchema = z.enum(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);
/** Severity labels shared by findings and plan validation. */
export const SeveritySchema = z.enum(["info", "low", "medium", "high", "critical"]);
/** Runtime schema for `FindingStatus`. */
export const FindingStatusSchema = z.enum(["Confirmed", "Suspected", "FalsePositive"]);
const FindingSourceSchema = z.enum(["nmap", "nuclei", "heuristic", "ai-chain"]);
/** Finding categories shared by reports and plan validation. */
export const VulnerabilityCategorySchema = z.enum([
	"sqli",
	"xss",
	"path-traversal",
	"idor",
	"ssrf",
	"ssti",
	"auth",
	"misconfig",
	"nuclei",
	"other",
]);

/** Zod schema validating `HttpRequestSpec`. */
export const HttpRequestSpecSchema: z.ZodType<HttpRequestSpec> = z.object({
	method: HttpMethodSchema,
	url: nonEmptyString,
	headers: stringRecord,
	body: z.string().optional(),
});

/** Zod schema validating a stored request and its captured command. */
export const FindingReproductionSchema: z.ZodType<FindingReproduction> = z.object({
	method: HttpMethodSchema,
	url: nonEmptyString,
	headers: stringRecord,
	body: z.string().optional(),
	curlCommand: nonEmptyString,
});

/** Zod schema validating non-empty human review conditions. */
export const VerificationCriteriaSchema: z.ZodType<VerificationCriteria> = z.object({
	pass: z.array(nonEmptyString).min(1),
	fail: z.array(nonEmptyString).min(1),
});

/** Zod schema validating `HttpResponseSnapshot`. */
export const HttpResponseSnapshotSchema: z.ZodType<HttpResponseSnapshot> = z.object({
	status: z.number().finite(),
	bodyLength: z.number().finite(),
	latencyMs: z.number().finite(),
	structureHash: z.string(),
	bodyHash: z.string().optional(),
	headers: stringRecord,
	bodySnippet: z.string().optional(),
});

/** Zod schema validating `DifferentialMetrics`. */
export const DifferentialMetricsSchema: z.ZodType<DifferentialMetrics> = z.object({
	statusDelta: z.number().finite(),
	lengthDelta: z.number().finite(),
	latencyDeltaMs: z.number().finite(),
	structureHashChanged: z.boolean(),
	reflectionMatched: z.boolean(),
	unencodedReflection: z.boolean().optional(),
	matchedIndicators: z.array(z.string()),
});

/** Zod schema validating `VerificationEvidence`. */
export const VerificationEvidenceSchema: z.ZodType<VerificationEvidence> = z.object({
	baselineRequest: HttpRequestSpecSchema.optional(),
	baseline: HttpResponseSnapshotSchema,
	probeRequest: HttpRequestSpecSchema,
	probeResponse: HttpResponseSnapshotSchema,
	diff: DifferentialMetricsSchema,
	verdict: z.object({ status: FindingStatusSchema, reason: nonEmptyString }).optional(),
	curlCommand: nonEmptyString,
	baselineStatus: z.number().finite().optional(),
	baselineLength: z.number().finite().nonnegative().optional(),
	probeStatus: z.number().finite().optional(),
	probeLength: z.number().finite().nonnegative().optional(),
	contentType: z.string().optional(),
	bodySnippet: z.string().max(250).optional(),
	extracted: z.array(z.string()).optional(),
	verificationCriteria: VerificationCriteriaSchema.optional(),
});

/** Zod schema validating scanner-captured `ToolEvidence`. */
export const ToolEvidenceSchema: z.ZodType<ToolEvidence> = z.object({
	tool: z.enum(["nmap", "nuclei"]),
	checks: z.array(nonEmptyString).min(1),
	matcherName: z.string().optional(),
	status: z.number().int().optional(),
	headers: stringRecord.optional(),
	request: z.string().max(250).optional(),
	output: z.string().max(250).optional(),
	extracted: z.array(z.string()).optional(),
	commands: z.array(nonEmptyString),
	verificationCriteria: VerificationCriteriaSchema,
});

/** Zod schema validating `VulnerabilityFinding`. */
export const VulnerabilityFindingSchema: z.ZodType<VulnerabilityFinding> = z.object({
	id: nonEmptyString,
	title: nonEmptyString,
	severity: SeveritySchema,
	status: FindingStatusSchema,
	category: VulnerabilityCategorySchema,
	endpointUrl: nonEmptyString,
	parameter: z.string().optional(),
	description: nonEmptyString,
	remediation: z.string().optional(),
	source: FindingSourceSchema,
	reproduction: FindingReproductionSchema.optional(),
	evidence: VerificationEvidenceSchema.optional(),
	toolEvidence: ToolEvidenceSchema.optional(),
	classification: z.object({
		cveIds: z.array(z.string()).optional(),
		cweIds: z.array(z.string()).optional(),
		cvssScore: z.number().optional(),
	}).optional(),
	nucleiTemplatePath: z.string().optional(),
	detectedAt: z.number(),
});
