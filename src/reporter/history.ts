import {
	readdir,
} from "node:fs/promises";
import {
	join,
} from "node:path";

import {
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	createChalk,
	shouldUseColor,
} from "@/utils/index.ts";

import {
	formatDurationMs,
	type TerminalRenderOptions,
} from "./terminal.ts";
import {
	type LoadedScanReport,
	loadScanReport,
} from "./writer.ts";



/** Summary metadata for a single archived scan stored under `<outputDir>/history/<runId>`. */
export interface HistoryRunSummary {
	runId: string;
	target: string;
	mode: string;
	generatedAt: string;
	confirmed: number;
	suspected: number;
	durationMs: number;
}

/** Finding whose status or severity changed between two scan runs. */
export interface ChangedFindingEntry {
	previous: VulnerabilityFinding;
	current: VulnerabilityFinding;
}

/** Structured delta between an earlier scan report and a newer scan report. */
export interface ReportDiffResult {
	added: VulnerabilityFinding[];
	resolved: VulnerabilityFinding[];
	changed: ChangedFindingEntry[];
	addedEndpoints: string[];
	removedEndpoints: string[];
}



function pad2(n: number): string {
	return String(n).padStart(2, "0");
}

/** Builds a filesystem-safe `<sanitized-target>_<YYYYMMDD-HHmmss>` archive identifier. */
export function buildHistoryRunId(target: string, date: Date = new Date()): string {
	const slug = target
		.replace(/^https?:\/\//i, "")
		.replace(/[^a-zA-Z0-9.-]+/g, "_")
		.replace(/^_+|_+$/g, "")
		.slice(0, 48) || "target";
	const stamp = `${date.getFullYear()}${pad2(date.getMonth() + 1)}${pad2(date.getDate())}-${pad2(date.getHours())}${pad2(date.getMinutes())}${pad2(date.getSeconds())}`;
	return `${slug}_${stamp}`;
}

/** Resolves a report reference (`undefined` or `"latest"` -> `outputDir`, path -> as-is, else `<outputDir>/history/<runRef>`). */
export function resolveReportDir(outputDir: string, runRef?: string): string {
	const trimmed = runRef?.trim();
	if (!trimmed || trimmed === "latest") return outputDir;
	if (trimmed.includes("/") || trimmed.includes("\\") || trimmed.startsWith(".")) return trimmed;
	return join(outputDir, "history", trimmed);
}

/** Scans `<outputDir>/history/` and returns archived run summaries ordered newest-first. */
export async function listHistoryRuns(outputDir: string): Promise<HistoryRunSummary[]> {
	const historyDir = join(outputDir, "history");
	let entries: string[];
	try {
		entries = await readdir(historyDir);
	} catch {
		return [];
	}

	const runs: HistoryRunSummary[] = [];
	for (const runId of entries) {
		const reportFile = Bun.file(join(historyDir, runId, "report.json"));
		if (!(await reportFile.exists())) continue;
		try {
			const data = await reportFile.json() as {
				target?: string;
				mode?: string;
				generatedAt?: string;
				summary?: { confirmed?: number; suspected?: number };
				metrics?: { totalDurationMs?: number };
			};
			runs.push({
				runId,
				target: data.target ?? "unknown",
				mode: data.mode ?? "unknown",
				generatedAt: data.generatedAt ?? "",
				confirmed: data.summary?.confirmed ?? 0,
				suspected: data.summary?.suspected ?? 0,
				durationMs: data.metrics?.totalDurationMs ?? 0,
			});
		} catch {
			// Skip corrupted history entries without breaking listing.
		}
	}

	return runs.sort((a, b) => b.runId.localeCompare(a.runId));
}

function findingIdentityKey(f: VulnerabilityFinding): string {
	return `${f.endpointUrl}|${f.category}|${f.parameter ?? ""}|${f.title}`.toLowerCase();
}

/** Computes new, resolved, and status/severity-changed findings plus endpoint deltas between two reports. */
export function diffScanReports(prev: LoadedScanReport, curr: LoadedScanReport): ReportDiffResult {
	const prevMap = new Map<string, VulnerabilityFinding>();
	for (const f of prev.findings) {
		if (f.status !== "FalsePositive") prevMap.set(findingIdentityKey(f), f);
	}
	const currMap = new Map<string, VulnerabilityFinding>();
	for (const f of curr.findings) {
		if (f.status !== "FalsePositive") currMap.set(findingIdentityKey(f), f);
	}

	const added: VulnerabilityFinding[] = [];
	const changed: ChangedFindingEntry[] = [];
	for (const [key, cf] of currMap.entries()) {
		const pf = prevMap.get(key);
		if (!pf) {
			added.push(cf);
		} else if (pf.status !== cf.status || pf.severity !== cf.severity) {
			changed.push({ previous: pf, current: cf });
		}
	}
	const resolved: VulnerabilityFinding[] = [];
	for (const [key, pf] of prevMap.entries()) {
		if (!currMap.has(key)) resolved.push(pf);
	}

	const prevEps = new Set(prev.graph.endpoints.map((e) => `${e.method} ${e.url}`));
	const currEps = new Set(curr.graph.endpoints.map((e) => `${e.method} ${e.url}`));
	const addedEndpoints = [...currEps].filter((e) => !prevEps.has(e)).sort();
	const removedEndpoints = [...prevEps].filter((e) => !currEps.has(e)).sort();

	return { added, resolved, changed, addedEndpoints, removedEndpoints };
}

/** Renders archived scan runs as a compact aligned terminal table. */
export function renderHistoryList(runs: HistoryRunSummary[], options?: TerminalRenderOptions): string {
	const c = createChalk(options?.noColor ? false : (options?.useColor ?? shouldUseColor()));
	if (runs.length === 0) return c.dim("No archived scan runs found in history/.");
	const header = `${c.bold("RUN ID".padEnd(36))} ${c.bold("TARGET".padEnd(26))} ${c.bold("CONF".padEnd(5))} ${c.bold("SUSP".padEnd(5))} ${c.bold("TIME")}`;
	const rows = runs.map((r) => `${r.runId.padEnd(36)} ${r.target.slice(0, 26).padEnd(26)} ${String(r.confirmed).padEnd(5)} ${String(r.suspected).padEnd(5)} ${c.dim(formatDurationMs(r.durationMs))}`);
	return [header, ...rows].join("\n");
}

/** Renders the diff between two scan reports (`+ New`, `- Resolved`, `~ Changed`, and endpoint deltas). */
export function renderReportDiff(
	prevLabel: string,
	currLabel: string,
	diff: ReportDiffResult,
	options?: TerminalRenderOptions,
): string {
	const c = createChalk(options?.noColor ? false : (options?.useColor ?? shouldUseColor()));
	const lines: string[] = [
		c.bold(`Diff: ${prevLabel} -> ${currLabel}`),
		`Summary: +${diff.added.length} new, -${diff.resolved.length} resolved, ~${diff.changed.length} changed, endpoints +${diff.addedEndpoints.length}/-${diff.removedEndpoints.length}`,
	];
	for (const f of diff.added) {
		lines.push(`${c.red("+ New")}      [${f.status.toUpperCase()}] [${f.severity.toUpperCase()}] ${f.title} ${c.dim(`(${f.endpointUrl})`)}`);
	}
	for (const f of diff.resolved) {
		lines.push(`${c.green("- Resolved")} [${f.status.toUpperCase()}] [${f.severity.toUpperCase()}] ${f.title} ${c.dim(`(${f.endpointUrl})`)}`);
	}
	for (const { previous, current } of diff.changed) {
		lines.push(`${c.yellow("~ Changed")}  ${current.title} ${c.dim(`(${previous.status}/${previous.severity} -> ${current.status}/${current.severity}, ${current.endpointUrl})`)}`);
	}
	for (const ep of diff.addedEndpoints) lines.push(`${c.cyan("+ Endpoint")} ${ep}`);
	for (const ep of diff.removedEndpoints) lines.push(`${c.dim("- Endpoint")} ${ep}`);
	return lines.join("\n");
}

/** Loads two report directories and returns their formatted diff output for `difflux report --diff`. */
export async function compareReportRuns(
	outputDir: string,
	prevRef: string,
	currRef: string | undefined,
	options?: TerminalRenderOptions,
): Promise<string> {
	const prevDir = resolveReportDir(outputDir, prevRef);
	const currDir = resolveReportDir(outputDir, currRef);
	const [prev, curr] = await Promise.all([loadScanReport(prevDir), loadScanReport(currDir)]);
	return renderReportDiff(prevRef, currRef ?? "latest", diffScanReports(prev, curr), options);
}
