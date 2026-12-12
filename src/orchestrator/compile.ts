import {
	writeAndValidateNucleiTemplate,
} from "@/compiler/index.ts";
import {
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	type DebugLogger,
	getErrorMessage,
	type SubprocessRunner,
} from "@/utils/index.ts";



/**
 * Compiles every `Confirmed` finding with differential evidence into a validated Nuclei template under `templatesDir`,
 * setting `finding.nucleiTemplatePath`; per-finding failures become warnings.
 */
export async function compileConfirmedFindings(
	findings: VulnerabilityFinding[],
	templatesDir: string,
	options: { timeoutMs: number; runCmd: SubprocessRunner; log: DebugLogger; warnings: string[] },
): Promise<string[]> {
	const compiled: string[] = [];
	for (const finding of findings) {
		if (finding.status !== "Confirmed" || !finding.evidence) continue;
		try {
			const startMs = performance.now();
			const written = await writeAndValidateNucleiTemplate(finding, templatesDir, { timeoutMs: options.timeoutMs, runCmd: options.runCmd });
			finding.nucleiTemplatePath = written.filePath;
			compiled.push(written.filePath);
			options.warnings.push(...written.validation.warnings);
			options.log("Compile", `nuclei -validate completed for ${written.filePath}: valid=${written.validation.valid}, warnings=${written.validation.warnings.length}`, performance.now() - startMs);
		} catch (error) {
			options.warnings.push(`Template compilation failed for ${finding.id}: ${getErrorMessage(error)}`);
		}
	}
	return compiled;
}
