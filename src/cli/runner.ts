import {
	loadAttackSurfaceGraph,
} from "@/graph/index.ts";
import {
	discoverScanTargetHosts,
	runScanPipeline,
	runVerifyPipeline,
} from "@/orchestrator/index.ts";
import {
	compareReportRuns,
	listHistoryRuns,
	renderHistoryList,
	renderTerminalTree,
	rerenderScanReport,
	resolveReportDir,
} from "@/reporter/index.ts";
import {
	syncBundledWordlist,
	updateNucleiTemplates,
} from "@/scanners/index.ts";
import {
	createChalk,
	createDebugLogger,
	getErrorMessage,
	shouldUseColor,
} from "@/utils/index.ts";

import {
	getUsageText,
	parseCliArgs,
} from "./args.ts";
import {
	buildScanConfig,
	resolveTargetWithGraph,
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
	emitProbePolicyBypassWarning,
	type ParsedCliOptions,
} from "./options.ts";
import {
	createStageProgressReporter,
	emitPipelineOutput,
} from "./progress.ts";
import {
	runScanCommand,
} from "./scan.ts";
import {
	checkForUpdate,
	RELEASES_PAGE_URL,
} from "./version-check.ts";



const DEFAULT_SPINNER_INTERVAL_MS = 500;



/** Runs a Nuclei template database update, printing progress unless quiet; returns subprocess warnings. */
async function runTemplateUpdate(
	options: ParsedCliOptions,
	updateFn: typeof updateNucleiTemplates,
	useColor: boolean,
): Promise<string[]> {
	const c = createChalk(useColor);
	const isQuiet = options.outputMode === "quiet";
	const debug = createDebugLogger(options.outputMode === "verbose", console.error, useColor);
	if (!isQuiet) console.log(c.bold("[difflux] Updating Nuclei templates"));
	const warnings = await updateFn({ timeoutMs: options.scannerTimeoutMs, log: debug.bind(undefined, "Update") });
	for (const warning of warnings) console.error(`${c.yellow("[WARN]")} ${warning}`);
	if (!isQuiet) console.log(`${c.green("[DONE]")} Nuclei templates updated${warnings.length > 0 ? ` (warnings=${warnings.length})` : ""}`);
	return warnings;
}

/** Prints a one-line notice when a newer release exists; silent when up to date, quiet, or the check fails. */
async function emitUpdateNotice(options: ParsedCliOptions, checkFn: typeof checkForUpdate, useColor: boolean): Promise<void> {
	if (options.outputMode === "quiet") return;
	const latest = await checkFn(options.outputDir, DIFFLUX_VERSION);
	if (!latest) return;
	const c = createChalk(useColor);
	console.log(`${c.yellow("[difflux]")} A new version is available: v${DIFFLUX_VERSION} → v${latest} ${c.dim(`(${RELEASES_PAGE_URL})`)}`);
}



/** Optional handler overrides for testing `runCli` subcommand routing without spawning external tools. */
export interface CliRunnerDependencies {
	runDoctorFn?: typeof runDoctor;
	fetchLlmModelsFn?: typeof fetchLlmModels;
	runScanFn?: typeof runScanPipeline;
	discoverHostsFn?: typeof discoverScanTargetHosts;
	runVerifyFn?: typeof runVerifyPipeline;
	updateNucleiTemplatesFn?: typeof updateNucleiTemplates;
	checkForUpdateFn?: typeof checkForUpdate;
	syncBundledWordlistFn?: typeof syncBundledWordlist;
	/** Optional stdout stream writer override for testing live stage progress output. */
	writeOut?: (chunk: string) => void;
	/** Optional TTY indicator override for testing carriage-return overwrite behavior. */
	isTTY?: boolean;
	/** Spinner rotation interval in milliseconds for TTY progress indicators (default: `500`). */
	spinnerIntervalMs?: number;
}



/**
 * Executes the `difflux` CLI for the given argument vector and returns a process exit code.
 * @returns `0` on success, `1` on argument errors or missing required binaries in `doctor`.
 */
export async function runCli(argv: string[], deps: CliRunnerDependencies = {}): Promise<number> {
	const doctorFn = deps.runDoctorFn ?? runDoctor;
	const modelsFn = deps.fetchLlmModelsFn ?? fetchLlmModels;
	const scanFn = deps.runScanFn ?? runScanPipeline;
	const discoverHostsFn = deps.discoverHostsFn ?? discoverScanTargetHosts;
	const verifyFn = deps.runVerifyFn ?? runVerifyPipeline;
	const updateTemplatesFn = deps.updateNucleiTemplatesFn ?? updateNucleiTemplates;
	const checkForUpdateFn = deps.checkForUpdateFn ?? checkForUpdate;
	const syncWordlistFn = deps.syncBundledWordlistFn ?? syncBundledWordlist;
	const writeOut = deps.writeOut ?? process.stdout.write.bind(process.stdout);
	const isTTY = deps.isTTY ?? Boolean(process.stdout.isTTY);
	let flushProgress = (): void => undefined;

	try {
		await syncWordlistFn();
		const options = parseCliArgs(argv);
		const useColor = shouldUseColor({ noColor: options.noColor, isTTY });
		const c = createChalk(useColor);
		const isQuiet = options.outputMode === "quiet";
		const progress = createStageProgressReporter(options.outputMode === "default", isTTY, useColor, writeOut, deps.spinnerIntervalMs ?? DEFAULT_SPINNER_INTERVAL_MS);
		flushProgress = progress.flushOnError;

		if (options.command !== "help" && options.command !== "version") {
			await emitUpdateNotice(options, checkForUpdateFn, useColor);
		}

		switch (options.command) {
			case "help":
				console.log(options.helpText ?? getUsageText());
				return 0;
			case "version":
				console.log(`difflux v${DIFFLUX_VERSION}`);
				return 0;
			case "report": {
				if (options.reportList) {
					console.log(renderHistoryList(await listHistoryRuns(options.outputDir), { useColor }));
					return 0;
				}
				if (options.reportDiff?.length) {
					console.log(await compareReportRuns(options.outputDir, options.reportDiff[0]!, options.reportDiff[1], { useColor }));
					return 0;
				}
				const loaded = await rerenderScanReport(resolveReportDir(options.outputDir, options.reportRun));
				console.log(renderTerminalTree({ graph: loaded.graph, findings: loaded.findings, warnings: loaded.warnings }, { useColor, showAll: options.showAll }));
				console.log(`${c.green("[DONE]")} Confirmed=${loaded.confirmed}, Suspected=${loaded.suspected}, Templates=${loaded.compiledTemplates}, Reports=${loaded.reportPaths.join(", ")}`);
				return 0;
			}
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
			case "update": {
				const warnings = await runTemplateUpdate(options, updateTemplatesFn, useColor);
				return warnings.length > 0 ? 1 : 0;
			}
			case "scan":
				if (options.updateTemplates) await runTemplateUpdate(options, updateTemplatesFn, useColor);
				return await runScanCommand(options, { scanFn, discoverHostsFn, progress, useColor, isQuiet, showAll: options.showAll });
			case "verify": {
				const preloadedGraph = options.graphPath ? await loadAttackSurfaceGraph(options.graphPath) : undefined;
				const target = preloadedGraph ? resolveTargetWithGraph(options.targets[0], preloadedGraph) : options.targets[0];
				const config = buildScanConfig({ ...options, targets: target ? [target] : [] });
				const note = options.graphPath ? ` using graph ${options.graphPath}` : "";
				if (!isQuiet) {
					console.log(c.bold(`[difflux] Verifying ${config.target}${note}`));
					if (config.scope.relaxPolicy) await emitProbePolicyBypassWarning(useColor);
				}
				const result = await verifyFn(config, {
					preloadedGraph,
					onStageStart: progress.onStageStart,
					onStageComplete: progress.onStageComplete,
				});
				const confirmed = result.findings.filter((f) => f.status === "Confirmed").length;
				emitPipelineOutput({ graph: result.graph, findings: result.findings, warnings: result.warnings }, isQuiet, useColor, options.showAll);
				const reportSuffix = result.reportPaths?.length
					? `, Templates=${result.compiledTemplates?.length ?? 0}, Reports=${result.reportPaths.join(", ")}`
					: "";
				console.log(`${c.green("[DONE]")} Findings=${result.findings.length} (Confirmed=${confirmed})${reportSuffix}`);
				return 0;
			}
		}
	} catch (error) {
		flushProgress();
		const c = createChalk(shouldUseColor({ isTTY }));
		console.error(`${c.red("Error:")} ${getErrorMessage(error)}`);
		console.error(c.dim("Run 'difflux --help' for usage."));
		return 1;
	}
}
