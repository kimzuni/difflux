import {
	Command,
	CommanderError,
	InvalidArgumentError,
} from "commander";

import {
	type NmapPortConfig,
} from "@/types/index.ts";



/** Current semantic version of the `difflux` CLI. */
export const DIFFLUX_VERSION = "0.1.0";

/** Default directory path for generated reports and Nuclei YAML templates. */
export const DEFAULT_OUTPUT_DIR = "./difflux-output";

/** Default maximum number of concurrent outbound HTTP probes. */
export const DEFAULT_CONCURRENCY = 5;

/** Default timeout in milliseconds for outbound HTTP probes and scanner subprocesses. */
export const DEFAULT_TIMEOUT_MS = 10_000;

/** Default number of top TCP ports scanned by `nmap --top-ports` when no port flag is given. */
export const DEFAULT_TOP_PORTS = 1_000;



/** Top-level subcommands accepted by the CLI. */
export type CliCommand = "scan" | "verify" | "doctor" | "models" | "help" | "version";

/** Parsed command and normalized flag values from `process.argv`. */
export interface ParsedCliOptions {
	command: CliCommand;
	target?: string;
	noAi: boolean;
	outputDir: string;
	cookies: string[];
	headers: Record<string, string>;
	concurrency: number;
	/** Timeout in milliseconds for outbound requests and subprocesses. */
	timeoutMs: number;
	debug?: boolean;
	nmap: NmapPortConfig;
	templatePath?: string;
	helpText?: string;
}

interface SharedFlagValues {
	target?: string;
	ai?: boolean;
	output?: string;
	cookie?: string[];
	header?: Record<string, string>;
	concurrency?: number;
	timeout?: number;
	debug?: boolean;
	topPorts?: boolean | number;
	fullPorts?: boolean;
	ports?: string;
	skipNmap?: boolean;
	template?: string;
}



function createDefaultOptions(command: CliCommand): ParsedCliOptions {
	return {
		command,
		noAi: false,
		outputDir: DEFAULT_OUTPUT_DIR,
		cookies: [],
		headers: {},
		concurrency: DEFAULT_CONCURRENCY,
		timeoutMs: DEFAULT_TIMEOUT_MS,
		nmap: { mode: "top-ports", topPorts: DEFAULT_TOP_PORTS },
	};
}

function parsePositiveInt(raw: string): number {
	if (!/^\d+$/.test(raw)) {
		throw new InvalidArgumentError(`Expected positive integer, received "${raw}"`);
	}
	const parsed = Number.parseInt(raw, 10);
	if (!Number.isSafeInteger(parsed) || parsed < 1) {
		throw new InvalidArgumentError(`Expected positive integer, received "${raw}"`);
	}
	return parsed;
}

function parseTopPorts(raw: string): number {
	const parsed = parsePositiveInt(raw);
	if (parsed > 65_535) {
		throw new InvalidArgumentError(`Expected port count between 1 and 65535, received "${raw}"`);
	}
	return parsed;
}

function parsePortSpec(raw: string): string {
	const trimmed = raw.trim();
	if (trimmed.length === 0 || trimmed.startsWith("-")) {
		throw new InvalidArgumentError(`Invalid --ports specification "${raw}"`);
	}
	return trimmed;
}

function resolveNmapConfig(opts: SharedFlagValues): NmapPortConfig {
	const activeCount = [
		opts.topPorts !== undefined,
		opts.fullPorts === true,
		opts.ports !== undefined,
		opts.skipNmap === true,
	].filter(Boolean).length;

	if (activeCount > 1) {
		throw new InvalidArgumentError(
			"Options --top-ports, --full-ports, --ports, and --skip-nmap are mutually exclusive",
		);
	}
	if (opts.skipNmap) {
		return { mode: "skip" };
	}
	if (opts.fullPorts) {
		return { mode: "full" };
	}
	if (opts.ports !== undefined) {
		return { mode: "custom", ports: opts.ports };
	}
	return {
		mode: "top-ports",
		topPorts: typeof opts.topPorts === "number" ? opts.topPorts : DEFAULT_TOP_PORTS,
	};
}

function collectCookies(value: string, previous: string[]): string[] {
	return [...previous, value];
}

function collectHeaders(raw: string, previous: Record<string, string>): Record<string, string> {
	const separatorIndex = raw.indexOf(":");
	if (separatorIndex <= 0) {
		throw new InvalidArgumentError(`Invalid --header format "${raw}" (expected "Key: Value")`);
	}
	const key = raw.slice(0, separatorIndex).trim();
	const value = raw.slice(separatorIndex + 1).trim();
	if (key.length === 0) {
		throw new InvalidArgumentError(`Invalid --header key in "${raw}"`);
	}
	return { ...previous, [key]: value };
}

function attachRequestOptions(cmd: Command): Command {
	return cmd
		.option("--cookie <name=value>", "Cookie to include in requests (repeatable)", collectCookies, [])
		.option("--header <Key: Value>", "Custom HTTP header to include in requests (repeatable)", collectHeaders, {})
		.option("--concurrency <n>", "Max concurrent requests", parsePositiveInt, DEFAULT_CONCURRENCY)
		.option("--timeout <ms>", "Request/subprocess timeout in ms", parsePositiveInt, DEFAULT_TIMEOUT_MS)
		.option("--debug", "Print verbose stage-by-stage debug logs to stderr");
}

function buildProgram(
	onParsed?: (result: ParsedCliOptions) => void,
	onWriteOut?: (chunk: string) => void,
): Command {
	const program = new Command();
	program
		.name("difflux")
		.description("Autonomous differential black-box pentest CLI")
		.version(DIFFLUX_VERSION, "-v, --version", "Show version")
		.exitOverride()
		.configureOutput({
			writeOut: (str) => onWriteOut?.(str),
			writeErr: () => undefined,
		});

	const toOptions = (command: "scan" | "verify" | "doctor" | "models", opts: SharedFlagValues): ParsedCliOptions => ({
		command,
		target: opts.target,
		noAi: opts.ai === false,
		outputDir: opts.output ?? DEFAULT_OUTPUT_DIR,
		cookies: opts.cookie ?? [],
		headers: opts.header ?? {},
		concurrency: opts.concurrency ?? DEFAULT_CONCURRENCY,
		timeoutMs: opts.timeout ?? DEFAULT_TIMEOUT_MS,
		debug: opts.debug === true,
		nmap: resolveNmapConfig(opts),
		templatePath: opts.template,
	});

	attachRequestOptions(
		program
			.command("scan")
			.description("Run recon, attack surface graph, scanning, differential verification, and reporting")
			.requiredOption("-t, --target <target>", "Target host, IP, host:port, or URL")
			.option("--no-ai", "Run in deterministic heuristic mode without LLM calls")
			.option("-o, --output <dir>", "Output directory for reports/templates", DEFAULT_OUTPUT_DIR)
			.option("--top-ports [count]", `Scan top N common ports with nmap (default: ${DEFAULT_TOP_PORTS})`, parseTopPorts)
			.option("--full-ports", "Scan all 65,535 TCP ports with nmap (-p-)")
			.option("--ports <spec>", "Explicit nmap port specification (e.g., 80,443,8080 or 1-1000)", parsePortSpec)
			.option("--skip-nmap", "Skip nmap port scanning and inspect only the target URL port"),
	).action((opts: SharedFlagValues) => {
		onParsed?.(toOptions("scan", opts));
	});

	attachRequestOptions(
		program
			.command("verify")
			.description("Verify a target using a specific Nuclei template or differential probe")
			.requiredOption("-t, --target <target>", "Target host, IP, host:port, or URL")
			.option("--template <path>", "Trusted local Nuclei YAML template path"),
	).action((opts: SharedFlagValues) => {
		onParsed?.(toOptions("verify", opts));
	});

	program
		.command("doctor")
		.description("Check local scanner binaries (nmap, katana, nuclei) and LLM endpoint connectivity")
		.option("--timeout <ms>", "Check timeout in ms", parsePositiveInt, DEFAULT_TIMEOUT_MS)
		.action((opts: SharedFlagValues) => {
			onParsed?.(toOptions("doctor", opts));
		});

	program
		.command("models")
		.description("List available models from the configured LLM endpoint")
		.option("--timeout <ms>", "Request timeout in ms", parsePositiveInt, DEFAULT_TIMEOUT_MS)
		.action((opts: SharedFlagValues) => {
			onParsed?.(toOptions("models", opts));
		});

	return program;
}

/** Formats the CLI help text for the root program or a specific subcommand. */
export function getUsageText(subcommand?: "scan" | "verify" | "doctor" | "models"): string {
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
