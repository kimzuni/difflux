import {
	type PipelineStage,
} from "@/orchestrator/index.ts";
import {
	renderStageStart,
	renderStageSummary,
	renderTerminalTree,
	SPINNER_FRAMES,
	type TerminalTreeInput,
} from "@/reporter/index.ts";
import {
	createChalk,
} from "@/utils/index.ts";



/** Live stage progress callbacks returned by `createStageProgressReporter`. */
export type StageProgressReporter = ReturnType<typeof createStageProgressReporter>;



/** Creates live stage progress callbacks (spinner on TTY, plain lines otherwise) for `scan` and `verify`. */
export function createStageProgressReporter(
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

/** Prints the result tree, or only warnings in `--quiet` mode. */
export function emitPipelineOutput(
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
