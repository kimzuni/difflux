import {
	type AttackSurfaceGraph,
	type EndpointNode,
	type ScanConfig,
	type ServiceNode,
	type TargetScope,
	type ValidationResult,
	type VerificationEvidence,
	type VulnerabilityFinding,
} from "@/types/index.ts";

import {
	AttackSurfaceGraphSchema,
	EndpointNodeSchema,
	ScanConfigSchema,
	ServiceNodeSchema,
	TargetScopeSchema,
	VerificationEvidenceSchema,
	VulnerabilityFindingSchema,
} from "./schemas.ts";



/** Checks whether `value` conforms to `TargetScope`. */
export const isTargetScope = (value: unknown): value is TargetScope =>
	TargetScopeSchema.safeParse(value).success;

/** Checks whether `value` conforms to `ScanConfig`. */
export const isScanConfig = (value: unknown): value is ScanConfig =>
	ScanConfigSchema.safeParse(value).success;

/** Validates `value` as a `ScanConfig` and returns a `ValidationResult`. */
export function validateScanConfig(value: unknown): ValidationResult<ScanConfig> {
	const result = ScanConfigSchema.safeParse(value);
	if (!result.success) {
		const issue = result.error.issues[0];
		const path = issue?.path.join(".") ?? "";
		return {
			ok: false,
			error: `Invalid ScanConfig${path ? ` (${path})` : ""}: ${issue?.message ?? "validation failed"}`,
		};
	}
	return { ok: true, value: result.data };
}

/** Checks whether `value` conforms to `ServiceNode`. */
export const isServiceNode = (value: unknown): value is ServiceNode =>
	ServiceNodeSchema.safeParse(value).success;

/** Checks whether `value` conforms to `EndpointNode`. */
export const isEndpointNode = (value: unknown): value is EndpointNode =>
	EndpointNodeSchema.safeParse(value).success;

/** Checks whether `value` conforms to `AttackSurfaceGraph`. */
export const isAttackSurfaceGraph = (value: unknown): value is AttackSurfaceGraph =>
	AttackSurfaceGraphSchema.safeParse(value).success;

/** Checks whether `value` conforms to `VerificationEvidence`. */
export const isVerificationEvidence = (value: unknown): value is VerificationEvidence =>
	VerificationEvidenceSchema.safeParse(value).success;

/** Checks whether `value` conforms to `VulnerabilityFinding`. */
export const isVulnerabilityFinding = (value: unknown): value is VulnerabilityFinding =>
	VulnerabilityFindingSchema.safeParse(value).success;
