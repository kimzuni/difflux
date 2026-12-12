import {
	z,
} from "zod";

import {
	type AttackSurfaceGraph,
	type AuthContext,
	type EndpointNode,
	type ExploitExtractRule,
	type ExploitHypothesis,
	type ExploitStep,
	type LLMConfig,
	type LLMPlanResponse,
	type NmapPortConfig,
	type ScanConfig,
	type ServiceNode,
	type ServiceScriptMetadata,
	type TargetScope,
} from "@/types/index.ts";

import {
	HttpMethodSchema,
	SeveritySchema,
	VulnerabilityCategorySchema,
} from "./finding-schemas.ts";



export * from "./finding-schemas.ts";



const nonEmptyString = z.string().refine((s) => s.trim().length > 0, "Expected non-empty string");
const portSchema = z.number().int().min(1).max(65535);
const stringRecord = z.record(z.string(), z.string());

/** Zod schema validating `TargetScope` boundaries and port ranges. */
export const TargetScopeSchema: z.ZodType<TargetScope> = z.object({
	rawTarget: nonEmptyString,
	allowedHosts: z.array(z.string()),
	allowedCidrs: z.array(z.string()),
	allowedPorts: z.array(portSchema),
	allowSubdomains: z.boolean(),
});

/** Zod schema validating `LLMConfig`. */
export const LLMConfigSchema: z.ZodType<LLMConfig> = z.object({
	baseUrl: nonEmptyString,
	apiKey: z.string().optional(),
	model: nonEmptyString,
});

/** Zod schema validating `NmapPortConfig`. */
export const NmapPortConfigSchema: z.ZodType<NmapPortConfig> = z.object({
	mode: z.enum(["top-ports", "full", "custom", "skip"]),
	topPorts: portSchema.optional(),
	ports: nonEmptyString.optional(),
});

/** Zod schema validating `ScanConfig` with positive concurrency and timeout constraints. */
export const ScanConfigSchema: z.ZodType<ScanConfig> = z.object({
	target: nonEmptyString,
	targetCidr: nonEmptyString.optional(),
	scope: TargetScopeSchema,
	noAi: z.boolean(),
	outputDir: nonEmptyString,
	cookies: z.array(z.string()),
	headers: stringRecord,
	concurrency: z.number().int().min(1),
	timeoutMs: z.number().finite().positive(),
	scannerTimeoutMs: z.number().finite().positive().optional(),
	llmTimeoutMs: z.number().finite().positive().optional(),
	outputMode: z.enum(["default", "verbose", "quiet"]).optional(),
	noColor: z.boolean().optional(),
	noFuzz: z.boolean().optional(),
	wordlistPath: nonEmptyString.optional(),
	nmap: NmapPortConfigSchema.optional(),
	llm: LLMConfigSchema.optional(),
	cache: z.object({
		dir: nonEmptyString,
		ttlMs: z.number().int().positive(),
		toolVersion: nonEmptyString,
	}).optional(),
});

/** Zod schema validating `ServiceScriptMetadata`. */
export const ServiceScriptMetadataSchema: z.ZodType<ServiceScriptMetadata> = z.object({
	scripts: stringRecord.optional(),
	sshAuthMethods: z.array(z.string()).optional(),
	sshWeakAlgorithms: z.array(z.string()).optional(),
	ftpAnonymousAllowed: z.boolean().optional(),
});

/** Zod schema validating `ServiceNode`. */
export const ServiceNodeSchema: z.ZodType<ServiceNode> = z.object({
	host: nonEmptyString,
	port: portSchema,
	protocol: z.enum(["tcp", "udp"]),
	service: nonEmptyString,
	product: z.string().optional(),
	version: z.string().optional(),
	banner: z.string().optional(),
	isHttp: z.boolean(),
	scheme: z.enum(["http", "https"]).optional(),
	technologies: z.array(z.string()),
	metadata: ServiceScriptMetadataSchema.optional(),
});

/** Zod schema validating `EndpointNode`. */
export const EndpointNodeSchema: z.ZodType<EndpointNode> = z.object({
	id: nonEmptyString,
	url: nonEmptyString,
	method: HttpMethodSchema,
	path: z.string(),
	queryParams: z.array(z.string()),
	formFields: z.array(z.string()),
	headers: stringRecord,
	statusCode: z.number().finite().optional(),
	contentType: z.string().optional(),
	server: z.string().optional(),
	technologies: z.array(z.string()).optional(),
	pageTitle: z.string().optional(),
	generator: z.string().optional(),
	bodySnippet: z.string().optional(),
	authRequired: z.boolean(),
	attackSurfaceScore: z.number().finite(),
	tags: z.array(z.string()),
	source: z.enum(["nmap", "ffuf", "katana", "manual"]),
});

/** Zod schema validating `AuthContext`. */
export const AuthContextSchema: z.ZodType<AuthContext> = z.object({
	name: nonEmptyString,
	headers: stringRecord,
	cookies: stringRecord,
	sourceEndpoint: z.string().optional(),
});

/** Zod schema validating `AttackSurfaceGraph`. */
export const AttackSurfaceGraphSchema: z.ZodType<AttackSurfaceGraph> = z.object({
	target: nonEmptyString,
	generatedAt: nonEmptyString,
	services: z.array(ServiceNodeSchema),
	endpoints: z.array(EndpointNodeSchema),
	technologies: z.array(z.string()),
	authContexts: z.array(AuthContextSchema),
});

const ExploitExtractRuleSchema: z.ZodType<ExploitExtractRule> = z.object({
	name: nonEmptyString,
	from: z.enum(["header", "body", "cookie"]),
	pattern: nonEmptyString,
});

const nullToUndefined = <T extends z.ZodTypeAny>(schema: T) => z.preprocess((val) => (val === null ? undefined : val), schema);

const stepBodySchema = z.preprocess(
	(val) => (val === null ? undefined : (typeof val === "object" ? JSON.stringify(val) : val)),
	z.string().optional(),
);

/** Zod schema validating `ExploitStep` while rejecting PUT, PATCH, and DELETE. */
export const ExploitStepSchema: z.ZodType<ExploitStep, unknown> = z.object({
	name: nonEmptyString,
	method: HttpMethodSchema.exclude(["PUT", "PATCH", "DELETE"]),
	url: nonEmptyString,
	headers: nullToUndefined(stringRecord.optional()),
	body: stepBodySchema,
	extract: nullToUndefined(z.array(ExploitExtractRuleSchema).optional()),
});

/** Zod schema validating `ExploitHypothesis` with at least one step. */
export const ExploitHypothesisSchema: z.ZodType<ExploitHypothesis, unknown> = z.object({
	title: nonEmptyString,
	category: VulnerabilityCategorySchema,
	severity: SeveritySchema,
	targetEndpoint: nonEmptyString,
	parameter: nullToUndefined(z.string().optional()),
	rationale: nonEmptyString,
	steps: z.array(ExploitStepSchema).min(1),
	expectedIndicators: nullToUndefined(z.array(z.string()).default([])),
});

/** Zod schema validating `LLMPlanResponse`. */
export const LLMPlanResponseSchema: z.ZodType<LLMPlanResponse, unknown> = z.object({
	hypotheses: z.array(ExploitHypothesisSchema),
});
