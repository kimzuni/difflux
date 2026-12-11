import chalk from "chalk";

import {
	runScanPipeline,
	runVerifyPipeline,
} from "@/orchestrator/index.ts";
import {
	syncBundledWordlist,
} from "@/scanners/index.ts";
import {
	getErrorMessage,
} from "@/utils/index.ts";

import {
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
import {
	fetchLlmModels,
	formatModelsOutput,
} from "./models.ts";
import {
	DIFFLUX_VERSION,
} from "./options.ts";



/** Optional handler overrides for testing `runCli` subcommand routing without spawning external tools. */
export interface CliRunnerDependencies {
	runDoctorFn?: typeof runDoctor;
	fetchLlmModelsFn?: typeof fetchLlmModels;
	runScanFn?: typeof runScanPipeline;
	runVerifyFn?: typeof runVerifyPipeline;
	syncBundledWordlistFn?: typeof syncBundledWordlist;
}



/**
 * Executes the `difflux` CLI for the given argument vector and returns a process exit code.
 * @returns `0` on success, `1` on argument errors or missing required binaries in `doctor`.
 */
export async function runCli(argv: string[], deps: CliRunnerDependencies = {}): Promise<number> {
	const doctorFn = deps.runDoctorFn ?? runDoctor;
	const modelsFn = deps.fetchLlmModelsFn ?? fetchLlmModels;
	const scanFn = deps.runScanFn ?? runScanPipeline;
	const verifyFn = deps.runVerifyFn ?? runVerifyPipeline;
	const syncWordlistFn = deps.syncBundledWordlistFn ?? syncBundledWordlist;

	try {
		await syncWordlistFn();
		const options = parseCliArgs(argv);

		switch (options.command) {
			case "help":
				console.log(options.helpText ?? getUsageText());
				return 0;
			case "version":
				console.log(`difflux v${DIFFLUX_VERSION}`);
				return 0;
			case "doctor": {
				const report = await doctorFn(options.timeoutMs);
				console.log(formatDoctorReport(report));
				return report.allBinariesAvailable ? 0 : 1;
			}
			case "models": {
				const llm = await modelsFn(options.timeoutMs);
				console.log(formatModelsOutput(llm));
				return llm.configured && !llm.reachable ? 1 : 0;
			}
			case "scan": {
				const config = buildScanConfig(options);
				console.log(
					chalk.bold(`[difflux] Starting scan for ${config.target}`)
					+ ` (mode=${config.noAi ? "deterministic" : "ai-hybrid"}, output=${config.outputDir})`,
				);
				const result = await scanFn(config);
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
				const result = await verifyFn(config, options.templatePath);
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
		console.error(`${chalk.red("Error:")} ${getErrorMessage(error)}`);
		console.error(chalk.dim("Run 'difflux --help' for usage."));
		return 1;
	}
}
