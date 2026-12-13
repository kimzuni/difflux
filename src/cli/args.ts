import {
	Command,
	CommanderError,
	InvalidArgumentError,
} from "commander";

import {
	description,
} from "@/pkg";
import {
	DEFAULT_CACHE_TTL_MS,
} from "@/orchestrator/index.ts";
import {
	isCidrTargetInput,
} from "@/verifier/index.ts";

import {
	collectCookies,
	collectHeaders,
	createDefaultOptions,
	DEFAULT_CONCURRENCY,
	DEFAULT_LLM_TIMEOUT_MS,
	DEFAULT_OUTPUT_DIR,
	DEFAULT_TIMEOUT_MS,
	DEFAULT_TOP_PORTS,
	DIFFLUX_VERSION,
	type ParsedCliOptions,
	parseGraphPath,
	parsePortSpec,
	parsePositiveInt,
	parseScanTarget,
	parseTopPorts,
	parseUpdateTarget,
	parseWordlistPath,
	resolveGraphPath,
	resolveNmapConfig,
	resolveOutputMode,
	type SharedFlagValues,
} from "./options.ts";



function parseCacheTtl(raw: string): number {
	const value = Number(raw.trim());
	if (raw.trim() === "" || !Number.isInteger(value) || value < 0) {
		throw new InvalidArgumentError(`Expected a non-negative integer (ms) for --cache-ttl, got "${raw}"`);
	}
	return value;
}

function collectScanTargets(raw: string, previous: string[] = []): string[] {
	const target = parseScanTarget(raw);
	return previous.includes(target) ? previous : [...previous, target];
}

function attachRequestOptions(cmd: Command): Command {
	return cmd
		.option("-b, --cookie <name=value>", "Cookie to include in requests (repeatable)", collectCookies, [])
		.option("-H, --header <Key: Value>", "Custom HTTP header to include in requests (repeatable)", collectHeaders, {})
		.option("-c, --concurrency <n>", "Max concurrent requests", parsePositiveInt, DEFAULT_CONCURRENCY)
		.option("--http-timeout <ms>", "HTTP request timeout in ms", parsePositiveInt, DEFAULT_TIMEOUT_MS)
		.option("--scanner-timeout <ms>", "External scanner subprocess timeout in ms (default: no timeout)", parsePositiveInt)
		.option("-v, --verbose", "Print detailed [debug][Stage] logs and final tree summary")
		.option("-q, --quiet", "Suppress progress and tree output; emit only warnings/errors and [DONE]")
		.option("--no-color", "Disable ANSI color output")
		.option("-a, --show-all", "Show all discovered services and endpoints in terminal tree");
}

function buildProgram(
	onParsed?: (result: ParsedCliOptions) => void,
	onWriteOut?: (chunk: string) => void,
): Command {
	const program = new Command();
	program
		.name("difflux")
		.description(description)
		.enablePositionalOptions()
		.version(DIFFLUX_VERSION, "-v, --version", "Show version")
		.exitOverride()
		.configureOutput({
			writeOut: (str) => onWriteOut?.(str),
			writeErr: () => undefined,
		});

	const toOptions = (command: "scan" | "verify" | "report" | "doctor" | "models" | "update", opts: SharedFlagValues): ParsedCliOptions => {
		const outputDir = opts.output ?? DEFAULT_OUTPUT_DIR;
		return {
			command,
			targets: Array.isArray(opts.target) ? opts.target : (opts.target ? [opts.target] : []),
			noAi: opts.ai === false,
			noProbePolicy: opts.probePolicy === false,
			noFuzz: opts.fuzz === false,
			wordlistPath: opts.wordlist,
			outputDir,
			cookies: opts.cookie ?? [],
			headers: opts.header ?? {},
			concurrency: opts.concurrency ?? DEFAULT_CONCURRENCY,
			timeoutMs: opts.httpTimeout ?? DEFAULT_TIMEOUT_MS,
			scannerTimeoutMs: opts.scannerTimeout,
			llmTimeoutMs: opts.llmTimeout ?? DEFAULT_LLM_TIMEOUT_MS,
			outputMode: resolveOutputMode(opts),
			noColor: opts.color === false,
			showAll: opts.showAll === true,
			nmap: resolveNmapConfig(opts),
			pingOnly: opts.pingOnly === true,
			updateTemplates: Boolean(opts.update) || opts.templates === true,
			noCache: opts.cache === false,
			cacheTtlMs: opts.cacheTtl,
			graphPath: resolveGraphPath(opts.graph, outputDir),
			reportList: opts.list === true,
			reportDiff: opts.diff,
		};
	};

	attachRequestOptions(
		program
			.command("scan")
			.description("Run recon, attack surface graph, scanning, differential verification, and reporting")
			.option("-t, --target <target>", "Target host, IP, host:port, URL, or IPv4 CIDR (/24-/32); repeatable", collectScanTargets)
			.option("--no-cache", "Disable the Recon/nuclei/verify/LLM cache (no reads or writes)")
			.option("--cache-ttl <ms>", "Cache item lifetime in ms; expired items are deleted, 0 disables caching", parseCacheTtl, DEFAULT_CACHE_TTL_MS)
			.option("--no-ai", "Run in deterministic heuristic mode without LLM calls")
			.option("--no-probe-policy", "Disable probe content/method/payload policy and request caps (authorized targets only; scope still enforced)")
			.option("--no-fuzz", "Skip ffuf hidden path discovery during recon")
			.option("-w, --wordlist <path>", "Custom wordlist file path for ffuf discovery", parseWordlistPath)
			.option("-o, --output <dir>", "Output directory for reports/templates", DEFAULT_OUTPUT_DIR)
			.option("--llm-timeout <ms>", "LLM API request timeout in ms", parsePositiveInt, DEFAULT_LLM_TIMEOUT_MS)
			.option("--top-ports [count]", `Scan top N common ports with nmap (default: ${DEFAULT_TOP_PORTS})`, parseTopPorts)
			.option("--full-ports", "Scan all 65,535 TCP ports with nmap (-p-)")
			.option("-p, --ports <spec>", "Explicit nmap port specification (e.g., 80,443,8080 or 1-1000)", parsePortSpec)
			.option("--skip-nmap", "Skip nmap port scanning and inspect only the target URL port")
			.option("--ping-only", "For a CIDR target, only discover and print alive hosts (no scan)")
			.option("--update <target>", "Update resources before scanning (supported: template)", parseUpdateTarget),
	).action((opts: SharedFlagValues) => {
		if (!opts.target) {
			throw new InvalidArgumentError("required option '-t, --target <target>' not specified");
		}
		onParsed?.(toOptions("scan", opts));
	});

	attachRequestOptions(
		program
			.command("verify")
			.description("Verify a target using a differential probe or saved graph.json")
			.option("-t, --target <target>", "Target host, IP, host:port, or URL (optional when --graph is set)", parseScanTarget)
			.option("-g, --graph [path]", "Verify endpoints from a saved graph.json (default: <output>/graph.json; skips Recon and Nuclei)", parseGraphPath)
			.option("--no-ai", "Run in deterministic heuristic mode without LLM calls")
			.option("--no-probe-policy", "Disable probe content/method/payload policy and request caps (authorized targets only; scope still enforced)")
			.option("-o, --output <dir>", "Output directory for reports/templates", DEFAULT_OUTPUT_DIR)
			.option("--llm-timeout <ms>", "LLM API request timeout in ms", parsePositiveInt, DEFAULT_LLM_TIMEOUT_MS),
	).action((opts: SharedFlagValues) => {
		if (!opts.target && !opts.graph) {
			throw new InvalidArgumentError("required option '-t, --target <target>' not specified (or pass --graph <path>)");
		}
		if (typeof opts.target === "string" && isCidrTargetInput(opts.target) && !opts.graph) {
			throw new InvalidArgumentError("CIDR targets are only supported by the 'scan' subcommand");
		}
		onParsed?.(toOptions("verify", opts));
	});

	program
		.command("report")
		.description("Re-render saved reports, list archived history runs, or diff two runs without scanning")
		.argument("[run]", "Archived run ID (from history/) or directory path (default: latest)")
		.option("-o, --output <dir>", "Output directory containing graph.json, report.json, and history/", DEFAULT_OUTPUT_DIR)
		.option("-l, --list", "List archived scan runs under <output>/history/")
		.option("-d, --diff <runs...>", "Compare two runs (<prev> [curr]; defaults curr to latest)")
		.option("-a, --show-all", "Show all discovered services and endpoints in terminal tree")
		.option("--no-color", "Disable ANSI color output")
		.action((run: string | undefined, opts: SharedFlagValues) => {
			if (opts.list && opts.diff) {
				throw new InvalidArgumentError("Options --list and --diff are mutually exclusive");
			}
			if (opts.diff && opts.diff.length > 2) {
				throw new InvalidArgumentError("Option --diff accepts at most two run identifiers (<prev> [curr])");
			}
			onParsed?.({ ...toOptions("report", opts), reportRun: run });
		});

	program
		.command("doctor")
		.description("Check local scanner binaries (nmap, ffuf, katana, nuclei) and LLM endpoint connectivity")
		.option("--http-timeout <ms>", "Check timeout in ms", parsePositiveInt, DEFAULT_TIMEOUT_MS)
		.action((opts: SharedFlagValues) => {
			onParsed?.(toOptions("doctor", opts));
		});

	program
		.command("models")
		.description("List available models from the configured LLM endpoint")
		.option("--http-timeout <ms>", "Request timeout in ms", parsePositiveInt, DEFAULT_TIMEOUT_MS)
		.action((opts: SharedFlagValues) => {
			onParsed?.(toOptions("models", opts));
		});

	program
		.command("update")
		.description("Update local scanner resources (Nuclei template database via nuclei -ut)")
		.option("--templates", "Update the local Nuclei template database (nuclei -ut)")
		.option("--scanner-timeout <ms>", "External scanner subprocess timeout in ms (default: no timeout)", parsePositiveInt)
		.option("-v, --verbose", "Print detailed [debug][Update] logs")
		.option("-q, --quiet", "Suppress progress output; emit only warnings/errors and [DONE]")
		.option("--no-color", "Disable ANSI color output")
		.action((opts: SharedFlagValues) => {
			if (!opts.templates) {
				throw new InvalidArgumentError("required option '--templates' not specified");
			}
			onParsed?.(toOptions("update", opts));
		});

	return program;
}

/** Formats the CLI help text for the root program or a specific subcommand. */
export function getUsageText(subcommand?: "scan" | "verify" | "report" | "doctor" | "models" | "update"): string {
	const program = buildProgram();
	if (subcommand) {
		const cmd = program.commands.find((c) => c.name() === subcommand);
		if (cmd) {
			return cmd.helpInformation();
		}
	}
	return program.helpInformation();
}

/**
 * Parses CLI positional subcommand and flags into `ParsedCliOptions` using Commander.
 * @throws {Error} On unknown commands/options, malformed headers, invalid integers, or missing `--target`.
 */
export function parseCliArgs(argv: string[]): ParsedCliOptions {
	if (argv.length === 0) {
		return { ...createDefaultOptions("help"), helpText: getUsageText() };
	}

	let parsed: ParsedCliOptions | undefined;
	let capturedHelp = "";
	const program = buildProgram(
		(result) => {
			parsed = result;
		},
		(chunk) => {
			capturedHelp += chunk;
		},
	);

	try {
		program.parse(argv, { from: "user" });
	} catch (error) {
		if (error instanceof CommanderError) {
			if (error.code === "commander.helpDisplayed" || error.code === "commander.help") {
				return {
					...createDefaultOptions("help"),
					helpText: capturedHelp.trimEnd() || getUsageText(),
				};
			}
			if (error.code === "commander.version") {
				return createDefaultOptions("version");
			}
		}
		const message = error instanceof Error ? error.message.replace(/^error:\s*/i, "") : String(error);
		throw new Error(message, { cause: error });
	}

	return parsed ?? { ...createDefaultOptions("help"), helpText: getUsageText() };
}
