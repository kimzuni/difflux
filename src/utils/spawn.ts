import {
	type DebugLogger,
	shellArg,
} from "./helpers.ts";



/** Captured output and exit status from a bounded external scanner subprocess. */
export interface SubprocessResult {
	exitCode: number;
	stdout: string;
	stderr: string;
	timedOut: boolean;
}

/** Injectable subprocess runner signature for deterministic unit tests. */
export type SubprocessRunner = (cmd: string[], timeoutMs?: number) => Promise<SubprocessResult>;



/**
 * Executes an external binary using `Bun.spawn` with no shell interpolation.
 * @param cmd Binary name and argument vector passed directly to `Bun.spawn`.
 * @param timeoutMs Maximum runtime in milliseconds before the process is killed; omit to run without a timeout.
 */
export async function runSubprocess(cmd: string[], timeoutMs?: number): Promise<SubprocessResult> {
	const proc = Bun.spawn(cmd, {
		stdin: "ignore",
		stdout: "pipe",
		stderr: "pipe",
	});

	let timedOut = false;
	const timer = timeoutMs === undefined
		? undefined
		: setTimeout(() => {
				timedOut = true;
				proc.kill();
			}, timeoutMs);

	try {
		const [stdout, stderr, exitCode] = await Promise.all([
			new Response(proc.stdout).text(),
			new Response(proc.stderr).text(),
			proc.exited,
		]);
		return { exitCode, stdout, stderr, timedOut };
	} finally {
		if (timer !== undefined) clearTimeout(timer);
	}
}

/** Evaluates a `SubprocessResult` for timeout or non-zero exit warnings and indicates whether stdout is usable. */
export function evaluateSubprocessResult(
	toolName: string,
	target: string,
	res: SubprocessResult,
	timeoutMs?: number,
): { warnings: string[]; hasUsableOutput: boolean } {
	const warnings: string[] = [];
	if (res.timedOut) {
		warnings.push(`${toolName} timed out after ${timeoutMs}ms for ${target}`);
	}
	if (res.exitCode !== 0 && !res.stdout.trim()) {
		warnings.push(`${toolName} exited with code ${res.exitCode}: ${res.stderr.trim() || "no output"}`);
		return { warnings, hasUsableOutput: false };
	}
	return { warnings, hasUsableOutput: true };
}

/** Wraps `runCmd` so each subprocess logs its exact command line on start; callers log the detailed `completed for` result. */
export function withCommandLogging(runCmd: SubprocessRunner, log: DebugLogger, stage: string): SubprocessRunner {
	return (cmd, timeoutMs) => {
		log(stage, `Running ${cmd[0] ?? "command"}: ${cmd.map(shellArg).join(" ")}`);
		return runCmd(cmd, timeoutMs);
	};
}
