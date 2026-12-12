import {
	loadAttackSurfaceGraph,
} from "@/graph/index.ts";
import {
	type PipelineStage,
	runScanPipeline,
	runVerifyPipeline,
} from "@/orchestrator/index.ts";
import {
	compareReportRuns,
	listHistoryRuns,
	renderHistoryList,
	renderStageStart,
	renderStageSummary,
	renderTerminalTree,
	rerenderScanReport,
	resolveReportDir,
	SPINNER_FRAMES,
	type TerminalTreeInput,
} from "@/reporter/index.ts";
import {
	syncBundledWordlist,
} from "@/scanners/index.ts";
import {
	createChalk,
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
} from "./options.ts";



const DEFAULT_SPINNER_INTERVAL_MS = 500;



/** Optional handler overrides for testing `runCli` subcommand routing without spawning external tools. */
export interface CliRunnerDependencies {
	runDoctorFn?: typeof runDoctor;
	fetchLlmModelsFn?: typeof fetchLlmModels;
	runScanFn?: typeof runScanPipeline;
	runVerifyFn?: typeof runVerifyPipeline;
	syncBundledWordlistFn?: typeof syncBundledWordlist;
	/** Optional stdout stream writer override for testing live stage progress output. */
	writeOut?: (chunk: string) => void;
	/** Optional TTY indicator override for testing carriage-return overwrite behavior. */
	isTTY?: boolean;
	/** Spinner rotation interval in milliseconds for TTY progress indicators (default: `500`). */
	spinnerIntervalMs?: number;
}



function createStageProgressReporter(
	enabled: boolean,
	isTTY: boolean,
	useColor: boolean,
	writeOut: (chunk: string) => void,
	spinnerIntervalMs: number,
) {
	let activeInline = false;
	let startedAt: number | undefined;
	let timer: ReturnType<typeof setInterval> | undefined;

	const stopSpinner = (): void => {
		if (timer === undefined) return;
		clearInterval(timer);
		timer = undefined;
	};

	const startLine = (label: string): void => {
		stopSpinner();
		startedAt = performance.now();
		let frameIndex = 0;
		const line = renderStageStart(label, { useColor }, SPINNER_FRAMES[0]);
		if (isTTY) {
			writeOut(line);
			activeInline = true;
			timer = setInterval(() => {
				frameIndex = (frameIndex + 1) % SPINNER_FRAMES.length;
				writeOut(`\r\x1b[2K${renderStageStart(label, { useColor }, SPINNER_FRAMES[frameIndex])}`);
			}, spinnerIntervalMs);
			timer.unref();
		} else {
			writeOut(`${line}\n`);
		}
	};

	const completeLine = (label: string, summary: string): void => {
		stopSpinner();
		const elapsedMs = startedAt !== undefined ? performance.now() - startedAt : 0;
		startedAt = undefined;
		const line = renderStageSummary(label, summary, { useColor }, elapsedMs);
		writeOut(isTTY ? `\r\x1b[2K${line}\n` : `${line}\n`);
		if (isTTY) activeInline = false;
	};

	return {
		onHostsStart: enabled ? () => startLine("Hosts") : undefined,
		onHostsDiscovered: enabled ? (hosts: string[]) => completeLine("Hosts", hosts.length > 0 ? `${hosts.join(", ")} (${hosts.length} alive)` : "none (0 alive)") : undefined,
		onStageStart: enabled ? (stage: PipelineStage) => startLine(stage) : undefined,
		onStageComplete: enabled ? (stage: PipelineStage, summary: string) => completeLine(stage, summary) : undefined,
		flushOnError: () => {
			stopSpinner();
			if (!activeInline) return;
			writeOut("\n");
			activeInline = false;
		},
	};
}

function emitPipelineOutput(
	input: TerminalTreeInput,
	isQuiet: boolean,
	useColor: boolean,
	showAll: boolean,
): void {
	if (!isQuiet) {
		console.log(renderTerminalTree(input, { useColor, showAll }));
		return;
	}
	const c = createChalk(useColor);
	for (const warn of input.warnings ?? []) console.warn(`${c.yellow("[WARN]")} ${warn}`);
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
			case "scan": {
				const preloadedGraph = options.useCachePath ? await loadAttackSurfaceGraph(options.useCachePath) : undefined;
				const target = preloadedGraph ? resolveTargetWithGraph(options.target, preloadedGraph) : options.target;
				const config = buildScanConfig({ ...options, target });
				const cacheNote = options.useCachePath ? `, use-cache=${options.useCachePath}` : "";
				if (!isQuiet) {
					console.log(
						c.bold(`[difflux] Starting scan for ${config.target}`)
						+ ` (mode=${config.noAi ? "deterministic" : "ai-hybrid"}, output=${config.outputDir}${cacheNote})`,
					);
				}
				const result = await scanFn(config, {
					preloadedGraph,
					onHostsStart: progress.onHostsStart,
					onHostsDiscovered: progress.onHostsDiscovered,
					onStageStart: progress.onStageStart,
					onStageComplete: progress.onStageComplete,
				});
				emitPipelineOutput({ graph: result.graph, findings: result.findings, warnings: result.warnings }, isQuiet, useColor, options.showAll);
				console.log(`${c.green("[DONE]")} Confirmed=${result.metrics.counts.confirmed}, Suspected=${result.metrics.counts.suspected}, Templates=${result.compiledTemplates.length}, Reports=${result.reportPaths.join(", ") || result.metricsPath}`);
				return 0;
			}
			case "verify": {
				const preloadedGraph = options.graphPath ? await loadAttackSurfaceGraph(options.graphPath) : undefined;
				const target = preloadedGraph ? resolveTargetWithGraph(options.target, preloadedGraph) : options.target;
				const config = buildScanConfig({ ...options, target });
				const note = options.graphPath
					? ` using graph ${options.graphPath}`
					: (options.templatePath ? ` using template ${options.templatePath}` : "");
				if (!isQuiet) console.log(c.bold(`[difflux] Verifying ${config.target}${note}`));
				const result = await verifyFn(config, options.templatePath, {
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
