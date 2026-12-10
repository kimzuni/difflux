import {
	mkdir,
} from "node:fs/promises";
import {
	join,
} from "node:path";

import {
	runSubprocess,
	type SubprocessRunner,
} from "@/scanners/index.ts";
import {
	type VulnerabilityFinding,
} from "@/types/index.ts";

import {
	type CompiledNucleiTemplate,
	compileFindingToNucleiYaml,
	type CompileTemplateOptions,
} from "./nuclei-yaml.ts";



const DEFAULT_VALIDATE_TIMEOUT_MS = 15_000;



/** Options for validating a Nuclei YAML template file via `nuclei -validate -t <path>`. */
export interface ValidateTemplateOptions {
	/** Subprocess timeout in milliseconds (default: `15000`). */
	timeoutMs?: number;
	/** Optional subprocess runner override for deterministic unit tests. */
	runCmd?: SubprocessRunner;
}

/** Result of running `nuclei -validate -t <filePath>`. */
export interface TemplateValidationResult {
	valid: boolean;
	output: string;
	warnings: string[];
}

/** Result of compiling, writing to disk, and validating a Nuclei YAML template. */
export interface WrittenTemplateResult extends CompiledNucleiTemplate {
	filePath: string;
	validation: TemplateValidationResult;
}



/** Validates a Nuclei YAML template file using `nuclei -validate -t <filePath>`. */
export async function validateNucleiTemplate(
	filePath: string,
	options: ValidateTemplateOptions = {},
): Promise<TemplateValidationResult> {
	const timeoutMs = options.timeoutMs ?? DEFAULT_VALIDATE_TIMEOUT_MS;
	const runCmd = options.runCmd ?? runSubprocess;
	const args = ["nuclei", "-validate", "-duc", "-t", filePath];

	try {
		const res = await runCmd(args, timeoutMs);
		const output = `${res.stdout}\n${res.stderr}`.trim();
		const warnings: string[] = [];
		if (res.timedOut) {
			warnings.push(`nuclei -validate timed out after ${timeoutMs}ms`);
		}
		if (res.exitCode !== 0) {
			warnings.push(`nuclei -validate exited with code ${res.exitCode}`);
		}
		return {
			valid: !res.timedOut && res.exitCode === 0,
			output,
			warnings,
		};
	} catch (error) {
		const message = error instanceof Error ? error.message : String(error);
		return {
			valid: false,
			output: "",
			warnings: [`nuclei -validate failed: ${message}`],
		};
	}
}

/** Compiles a finding, writes the YAML template into `outputDir`, and validates it with `nuclei -validate`. */
export async function writeAndValidateNucleiTemplate(
	finding: VulnerabilityFinding,
	outputDir: string,
	options: CompileTemplateOptions & ValidateTemplateOptions = {},
): Promise<WrittenTemplateResult> {
	const compiled = compileFindingToNucleiYaml(finding, options);
	await mkdir(outputDir, { recursive: true });
	const filePath = join(outputDir, compiled.fileName);
	await Bun.write(filePath, compiled.yamlContent);
	const validation = await validateNucleiTemplate(filePath, options);

	return {
		...compiled,
		filePath,
		validation,
	};
}
