import chalk from "chalk";

import {
	runScanPipeline,
	runVerifyPipeline,
} from "@/orchestrator/index.ts";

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
					chalk.bold(`[difflux] Starting scan for ${config.target}`)
					+ ` (mode=${config.noAi ? "deterministic" : "ai-hybrid"}, output=${config.outputDir})`,
				);
				const result = await runScanPipeline(config);
				console.log(
					`${chalk.green("[DONE]")} Confirmed=${result.metrics.counts.confirmed}, `
					+ `Suspected=${result.metrics.counts.suspected}, `
					+ `Templates=${result.compiledTemplates.length}, `
					+ `Reports=${result.reportPaths.join(", ") || result.metricsPath}`,
				);
				for (const warn of result.warnings) {
					console.warn(`${chalk.yellow("[WARN]")} ${warn}`);
				}
				return 0;
			}
			case "verify": {
				const config = buildScanConfig(options);
				const templateNote = options.templatePath ? ` using template ${options.templatePath}` : "";
				console.log(chalk.bold(`[difflux] Verifying ${config.target}${templateNote}`));
				const result = await runVerifyPipeline(config, options.templatePath);
				const confirmed = result.findings.filter((f) => f.status === "Confirmed").length;
				console.log(
					`${chalk.green("[DONE]")} Findings=${result.findings.length} (Confirmed=${confirmed})`,
				);
				for (const warn of result.warnings) {
					console.warn(`${chalk.yellow("[WARN]")} ${warn}`);
				}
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
