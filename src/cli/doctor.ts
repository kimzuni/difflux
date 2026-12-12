import chalk from "chalk";

import {
	getErrorMessage,
	runSubprocess,
} from "@/utils/index.ts";

import {
	DIFFLUX_VERSION,
} from "./options.ts";
import {
	fetchLlmModels,
	formatLlmModelsSection,
	type LLMCheckResult,
} from "./models.ts";



/** Availability and version probe result for a single external scanner binary. */
export interface BinaryCheckResult {
	name: string;
	available: boolean;
	optional?: boolean;
	path?: string;
	version?: string;
	error?: string;
}

/** Aggregated environment diagnostics produced by `runDoctor`. */
export interface DoctorReport {
	binaries: BinaryCheckResult[];
	llm: LLMCheckResult;
	allBinariesAvailable: boolean;
}

/** Injectable side-effect dependencies for deterministic unit testing of `runDoctor`. */
export interface DoctorDependencies {
	which?: (binary: string) => string | null;
	getBinaryVersion?: (binary: string, timeoutMs: number) => Promise<string | undefined>;
	fetchFn?: (url: string, init?: RequestInit) => Promise<Response>;
	env?: Record<string, string | undefined>;
}



const REQUIRED_BINARIES = ["nmap", "ffuf", "katana", "nuclei"] as const;
const OPTIONAL_BINARIES = ["httpx"] as const;

async function defaultGetBinaryVersion(binary: string, timeoutMs: number): Promise<string | undefined> {
	const versionFlag = binary === "nmap" ? "--version" : binary === "ffuf" ? "-V" : "-version";
	const res = await runSubprocess([binary, versionFlag], timeoutMs);
	const combined = res.timedOut ? "" : `${res.stdout}\n${res.stderr}`.trim();
	const firstLine = combined.split(/\r?\n/).find((line) => line.trim().length > 0);
	return firstLine?.trim();
}

/**
 * Probes local `nmap`, `ffuf`, `katana`, and `nuclei` binaries plus `LLM_BASE_URL` reachability and models.
 * @param timeoutMs Per-check timeout in milliseconds.
 */
export async function runDoctor(
	timeoutMs = 5_000,
	deps: DoctorDependencies = {},
): Promise<DoctorReport> {
	const whichFn = deps.which ?? Bun.which.bind(Bun);
	const versionFn = deps.getBinaryVersion ?? defaultGetBinaryVersion;

	const binaries: BinaryCheckResult[] = [];
	const allChecks: { name: string; optional: boolean }[] = [
		...REQUIRED_BINARIES.map((name) => ({ name, optional: false })),
		...OPTIONAL_BINARIES.map((name) => ({ name, optional: true })),
	];
	for (const { name, optional } of allChecks) {
		const resolvedPath = whichFn(name);
		if (!resolvedPath) {
			binaries.push({ name, available: false, ...(optional ? { optional: true } : {}), error: "Not found in PATH" });
			continue;
		}

		try {
			const version = await versionFn(name, timeoutMs);
			binaries.push({ name, available: true, ...(optional ? { optional: true } : {}), path: resolvedPath, version });
		} catch (error) {
			binaries.push({
				name,
				available: true,
				...(optional ? { optional: true } : {}),
				path: resolvedPath,
				error: `Version check failed: ${getErrorMessage(error)}`,
			});
		}
	}

	const llm = await fetchLlmModels(timeoutMs, {
		fetchFn: deps.fetchFn,
		env: deps.env,
	});

	return {
		binaries,
		llm,
		allBinariesAvailable: binaries.filter((item) => !item.optional).every((item) => item.available),
	};
}

/** Formats a `DoctorReport` into a human-readable terminal diagnostic summary. */
export function formatDoctorReport(report: DoctorReport): string {
	const lines: string[] = [
		chalk.bold(`difflux doctor (v${DIFFLUX_VERSION})`),
		"",
		chalk.bold("External Scanners:"),
	];

	for (const bin of report.binaries) {
		if (bin.available) {
			const detail = bin.version ? `${bin.path ?? ""} (${bin.version})` : (bin.path ?? "installed");
			lines.push(`  ${chalk.green("[OK]")}   ${bin.name}: ${detail}`);
		} else if (bin.optional) {
			lines.push(`  ${chalk.yellow("[OPT]")}  ${bin.name}: ${bin.error ?? "not found"} (optional)`);
		} else {
			lines.push(`  ${chalk.red("[MISS]")} ${bin.name}: ${bin.error ?? "not found"}`);
		}
	}

	lines.push("");
	lines.push(chalk.bold("LLM Endpoint:"));
	if (!report.llm.configured) {
		lines.push(`  ${chalk.cyan("[INFO]")} ${report.llm.message}`);
	} else if (report.llm.reachable) {
		lines.push(`  ${chalk.green("[OK]")}   ${report.llm.message}`);
		lines.push(...formatLlmModelsSection(report.llm, "  "));
	} else {
		lines.push(`  ${chalk.yellow("[WARN]")} ${report.llm.message}`);
	}

	return lines.join("\n");
}
