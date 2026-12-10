import chalk from "chalk";

import {
	DIFFLUX_VERSION,
	getUsageText,
	parseCliArgs,
} from "./args.ts";
import {
	buildScanConfig,
} from "./config.ts";
import {
	formatDoctorReport,
	runDoctor,
} from "./doctor.ts";



/**
 * Executes the `difflux` CLI for the given argument vector and returns a process exit code.
 * @returns `0` on success, `1` on argument errors or missing required binaries in `doctor`.
 */
export async function runCli(argv: string[]): Promise<number> {
	try {
		const options = parseCliArgs(argv);

		switch (options.command) {
			case "help":
				console.log(getUsageText());
				return 0;
			case "version":
				console.log(`difflux v${DIFFLUX_VERSION}`);
				return 0;
			case "doctor": {
				const report = await runDoctor(options.timeoutMs);
				console.log(formatDoctorReport(report));
				return report.allBinariesAvailable ? 0 : 1;
			}
			case "scan": {
				const config = buildScanConfig(options);
				console.log(
					`[difflux] scan initialized for ${config.target} (mode=${config.noAi ? "deterministic" : "ai-hybrid"}, output=${config.outputDir})`,
				);
				console.log("[difflux] Recon/Scan orchestrator pipeline is not implemented yet (scheduled for M1-M4).");
				return 0;
			}
			case "verify": {
				const config = buildScanConfig(options);
				const templateNote = options.templatePath ? ` using template ${options.templatePath}` : "";
				console.log(`[difflux] verify initialized for ${config.target}${templateNote}`);
				console.log("[difflux] Differential verifier & Nuclei verification are scheduled for M2-M3.");
				return 0;
			}
		}
	} catch (error) {
		const message = error instanceof Error ? error.message : String(error);
		console.error(`${chalk.red("Error:")} ${message}`);
		console.error(chalk.dim("Run 'difflux --help' for usage."));
		return 1;
	}
}
