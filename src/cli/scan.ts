import {
	join,
} from "node:path";

import {
	type discoverScanTargetHosts,
	type OrchestratorResult,
	type runScanPipeline,
} from "@/orchestrator/index.ts";
import {
	createChalk,
	formatDurationMs,
	getErrorMessage,
	slugify,
} from "@/utils/index.ts";

import {
	buildScanConfig,
} from "./config.ts";
import {
	emitProbePolicyBypassWarning,
	type ParsedCliOptions,
} from "./options.ts";
import {
	emitPipelineOutput,
	type StageProgressReporter,
} from "./progress.ts";



/** Runtime collaborators shared by single- and multi-target `scan` runs. */
export interface ScanCommandContext {
	scanFn: typeof runScanPipeline;
	discoverHostsFn: typeof discoverScanTargetHosts;
	progress: StageProgressReporter;
	useColor: boolean;
	isQuiet: boolean;
	showAll: boolean;
}



/** Maps each target to a unique `<outputDir>/<target-slug>` directory so per-target reports never overwrite each other. */
export function buildTargetOutputDirs(outputDir: string, targets: string[]): string[] {
	const used = new Set<string>();
	return targets.map((target) => {
		const base = slugify(target.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "")) || "target";
		let slug = base;
		for (let suffix = 2; used.has(slug); suffix++) slug = `${base}-${suffix}`;
		used.add(slug);
		return join(outputDir, slug);
	});
}

/**
 * Handles `scan --ping-only`: for each `--target`, prints the alive hosts of a CIDR (or the single host otherwise),
 * one per line so operators can copy a host and re-run `scan` against it. Never runs Graph/Scan/Verify/Compile/Report.
 */
async function runPingOnly(options: ParsedCliOptions, ctx: ScanCommandContext): Promise<number> {
	const c = createChalk(ctx.useColor);
	const warnings: string[] = [];
	let total = 0;
	for (const target of options.targets) {
		const config = buildScanConfig({ ...options, targets: [target] });
		if (!ctx.isQuiet) console.log(c.bold(`[difflux] Host discovery for ${config.targetCidr ?? config.target}`));
		const res = await ctx.discoverHostsFn(config, config.scannerTimeoutMs, {});
		warnings.push(...res.warnings);
		for (const host of res.hosts) console.log(host);
		total += res.hosts.length;
	}
	for (const warning of warnings) console.error(`${c.yellow("[WARN]")} ${warning}`);
	if (!ctx.isQuiet) console.log(`${c.green("[DONE]")} Hosts=${total}`);
	return 0;
}

async function runSingleScan(options: ParsedCliOptions, ctx: ScanCommandContext, cacheRoot = options.outputDir): Promise<OrchestratorResult> {
	const c = createChalk(ctx.useColor);
	const config = buildScanConfig(options);
	if (config.cache) config.cache.dir = join(cacheRoot, "cache");
	const cacheNote = config.cache ? `, cache=${config.cache.dir} (ttl=${formatDurationMs(config.cache.ttlMs)})` : ", cache=off";
	if (!ctx.isQuiet) {
		console.log(
			c.bold(`[difflux] Starting scan for ${config.target}`)
			+ ` (mode=${config.noAi ? "deterministic" : "ai-hybrid"}, output=${config.outputDir}${cacheNote})`,
		);
		if (config.scope.relaxPolicy) await emitProbePolicyBypassWarning(ctx.useColor);
	}
	const result = await ctx.scanFn(config, {
		onHostsStart: ctx.progress.onHostsStart,
		onHostsDiscovered: ctx.progress.onHostsDiscovered,
		onStageStart: ctx.progress.onStageStart,
		onStageComplete: ctx.progress.onStageComplete,
	});
	emitPipelineOutput({ graph: result.graph, findings: result.findings, warnings: result.warnings }, ctx.isQuiet, ctx.useColor, ctx.showAll);
	console.log(`${c.green("[DONE]")} Confirmed=${result.metrics.counts.confirmed}, Suspected=${result.metrics.counts.suspected}, Templates=${result.compiledTemplates.length}, Reports=${result.reportPaths.join(", ") || result.metricsPath}`);
	return result;
}

/**
 * Runs `scan` for one or more `--target` values sequentially, each with its own strict scope and output subdirectory;
 * all targets share the `<output>/cache` per-target `Recon` cache.
 * A failing target is reported and skipped so the remaining targets still run.
 * @returns `0` when every target completed, otherwise `1`.
 */
export async function runScanCommand(options: ParsedCliOptions, ctx: ScanCommandContext): Promise<number> {
	if (options.pingOnly) {
		return runPingOnly(options, ctx);
	}

	const targets = options.targets;
	if (targets.length <= 1) {
		await runSingleScan(options, ctx);
		return 0;
	}

	const c = createChalk(ctx.useColor);
	const outputDirs = buildTargetOutputDirs(options.outputDir, targets);
	const totals = { confirmed: 0, suspected: 0, templates: 0, failed: [] as string[] };
	for (const [index, target] of targets.entries()) {
		try {
			const result = await runSingleScan({ ...options, targets: [target], outputDir: outputDirs[index]! }, ctx, options.outputDir);
			totals.confirmed += result.metrics.counts.confirmed;
			totals.suspected += result.metrics.counts.suspected;
			totals.templates += result.compiledTemplates.length;
		} catch (error) {
			ctx.progress.flushOnError();
			totals.failed.push(target);
			console.error(`${c.red("[ERROR]")} ${target}: ${getErrorMessage(error)}`);
		}
	}
	const failedNote = totals.failed.length > 0 ? ` (failed=${totals.failed.join(", ")})` : "";
	console.log(`${c.green("[DONE]")} Targets=${targets.length}${failedNote}, Confirmed=${totals.confirmed}, Suspected=${totals.suspected}, Templates=${totals.templates}, Outputs=${outputDirs.join(", ")}`);
	return totals.failed.length > 0 ? 1 : 0;
}
