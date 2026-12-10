/** Captured output and exit status from a bounded external scanner subprocess. */
export interface SubprocessResult {
	exitCode: number;
	stdout: string;
	stderr: string;
	timedOut: boolean;
}

/** Injectable subprocess runner signature for deterministic unit tests. */
export type SubprocessRunner = (cmd: string[], timeoutMs: number) => Promise<SubprocessResult>;



/**
 * Executes an external binary using `Bun.spawn` with a hard timeout and no shell interpolation.
 * @param cmd Binary name and argument vector passed directly to `Bun.spawn`.
 * @param timeoutMs Maximum runtime in milliseconds before the process is killed.
 */
export async function runSubprocess(cmd: string[], timeoutMs: number): Promise<SubprocessResult> {
	const proc = Bun.spawn(cmd, {
		stdout: "pipe",
		stderr: "pipe",
	});

	let timedOut = false;
	const timer = setTimeout(() => {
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
		clearTimeout(timer);
	}
}
