import chalk from "chalk";

import {
	DIFFLUX_VERSION,
} from "./args.ts";



/** Availability and version probe result for a single external scanner binary. */
export interface BinaryCheckResult {
	name: string;
	available: boolean;
	path?: string;
	version?: string;
	error?: string;
}

/** Connectivity check result for the configured OpenAI-compatible LLM endpoint. */
export interface LLMCheckResult {
	configured: boolean;
	reachable: boolean;
	baseUrl?: string;
	model?: string;
	statusCode?: number;
	message: string;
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

const REQUIRED_BINARIES = ["nmap", "katana", "nuclei"] as const;

async function defaultGetBinaryVersion(binary: string, timeoutMs: number): Promise<string | undefined> {
	const versionFlag = binary === "nmap" ? "--version" : "-version";
	const proc = Bun.spawn([binary, versionFlag], {
		stdout: "pipe",
		stderr: "pipe",
	});

	let timedOut = false;
	const timer = setTimeout(() => {
		timedOut = true;
		proc.kill();
	}, timeoutMs);

	try {
		const [stdoutText, stderrText] = await Promise.all([
			new Response(proc.stdout).text(),
			new Response(proc.stderr).text(),
		]);
		await proc.exited;
		if (timedOut) {
			return undefined;
		}
		const combined = `${stdoutText}\n${stderrText}`.trim();
		const firstLine = combined.split(/\r?\n/).find((line) => line.trim().length > 0);
		return firstLine?.trim();
	} finally {
		clearTimeout(timer);
	}
}

function buildModelsEndpoint(baseUrl: string): string {
	const trimmed = baseUrl.replace(/\/+$/, "");
	return trimmed.endsWith("/v1") ? `${trimmed}/models` : `${trimmed}/v1/models`;
}

/**
 * Probes local `nmap`, `katana`, and `nuclei` binaries plus `LLM_BASE_URL` reachability.
 * @param timeoutMs Per-check timeout in milliseconds.
 */
export async function runDoctor(
	timeoutMs = 5_000,
	deps: DoctorDependencies = {},
): Promise<DoctorReport> {
	const whichFn = deps.which ?? ((bin: string) => Bun.which(bin));
	const versionFn = deps.getBinaryVersion ?? defaultGetBinaryVersion;
	const fetchFn = deps.fetchFn ?? fetch;
	const env = deps.env ?? process.env;

	const binaries: BinaryCheckResult[] = [];
	for (const name of REQUIRED_BINARIES) {
		const resolvedPath = whichFn(name);
		if (!resolvedPath) {
			binaries.push({ name, available: false, error: "Not found in PATH" });
			continue;
		}

		try {
			const version = await versionFn(name, timeoutMs);
			binaries.push({ name, available: true, path: resolvedPath, version });
		} catch (error) {
			const message = error instanceof Error ? error.message : String(error);
			binaries.push({
				name,
				available: true,
				path: resolvedPath,
				error: `Version check failed: ${message}`,
			});
		}
	}

	const baseUrl = env.LLM_BASE_URL?.trim();
	const apiKey = env.LLM_API_KEY?.trim();
	const model = env.LLM_MODEL?.trim();

	let llm: LLMCheckResult;
	if (!baseUrl) {
		llm = {
			configured: false,
			reachable: false,
			model,
			message: "LLM_BASE_URL is not set (will fall back to deterministic --no-ai mode)",
		};
	} else {
		const endpoint = buildModelsEndpoint(baseUrl);
		const headers: Record<string, string> = {};
		if (apiKey) {
			headers.Authorization = `Bearer ${apiKey}`;
		}

		try {
			const response = await fetchFn(endpoint, {
				method: "GET",
				headers,
				signal: AbortSignal.timeout(timeoutMs),
			});
			llm = {
				configured: true,
				reachable: response.ok,
				baseUrl,
				model,
				statusCode: response.status,
				message: response.ok
					? `Reachable (${endpoint} -> HTTP ${response.status})`
					: `Endpoint responded with HTTP ${response.status} (${endpoint})`,
			};
		} catch (error) {
			const message = error instanceof Error ? error.message : String(error);
			llm = {
				configured: true,
				reachable: false,
				baseUrl,
				model,
				message: `Connection failed (${endpoint}): ${message}`,
			};
		}
	}

	return {
		binaries,
		llm,
		allBinariesAvailable: binaries.every((item) => item.available),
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
		} else {
			lines.push(`  ${chalk.red("[MISS]")} ${bin.name}: ${bin.error ?? "not found"}`);
		}
	}

	lines.push("");
	lines.push(chalk.bold("LLM Endpoint:"));
	if (!report.llm.configured) {
		lines.push(`  ${chalk.cyan("[INFO]")} ${report.llm.message}`);
	} else if (report.llm.reachable) {
		const modelInfo = report.llm.model ? ` | model=${report.llm.model}` : "";
		lines.push(`  ${chalk.green("[OK]")}   ${report.llm.message}${modelInfo}`);
	} else {
		lines.push(`  ${chalk.yellow("[WARN]")} ${report.llm.message}`);
	}

	return lines.join("\n");
}
