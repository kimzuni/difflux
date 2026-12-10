/** Error thrown when a generated probe payload matches a blocked destructive pattern. */
export class DestructivePayloadError extends Error {
	readonly matchedRule: string;

	constructor(matchedRule: string) {
		super(`Blocked destructive payload matching rule: ${matchedRule}`);
		this.name = "DestructivePayloadError";
		this.matchedRule = matchedRule;
	}
}

interface DestructiveRule {
	name: string;
	pattern: RegExp;
}



const DESTRUCTIVE_PATTERNS: readonly DestructiveRule[] = [
	{ name: "sql-drop", pattern: /\bdrop\s+(?:table|database|schema|user)\b/i },
	{ name: "sql-truncate", pattern: /\btruncate\s+table\b/i },
	{ name: "sql-delete", pattern: /\bdelete\s+from\b/i },
	{ name: "sql-alter", pattern: /\balter\s+(?:table|database|system)\b/i },
	{ name: "sql-shutdown", pattern: /\b(?:xp_cmdshell|shutdown\s+with\s+nowait)\b/i },
	{ name: "shell-rm", pattern: /\brm\s+-[a-z]*[rf][a-z]*\b/i },
	{ name: "shell-disk-wipe", pattern: /\b(?:mkfs(?:\.[a-z0-9]+)?|dd\s+if=|shred\s+)\b/i },
	{ name: "shell-fork-bomb", pattern: /:\(\)\s*\{[^}]*:\s*\|\s*:&/ },
	{ name: "shell-power", pattern: /\b(?:shutdown|reboot|poweroff|halt)\b(?:\s+-[a-z0-9]+|\s+now)/i },
];



/**
 * Ensures a probe payload does not contain destructive SQL or shell commands.
 * @throws {DestructivePayloadError} If `payload` matches any blocked destructive pattern.
 */
export function assertNonDestructivePayload(payload: string): void {
	for (const rule of DESTRUCTIVE_PATTERNS) {
		if (rule.pattern.test(payload)) {
			throw new DestructivePayloadError(rule.name);
		}
	}
}

/** Bounded async concurrency limiter for outbound HTTP probes and scanner tasks. */
export class ConcurrencyLimiter {
	private readonly maxConcurrency: number;
	private active = 0;
	private readonly queue: (() => void)[] = [];

	/** @param maxConcurrency Maximum number of tasks allowed to execute simultaneously (must be >= 1). */
	constructor(maxConcurrency: number) {
		if (!Number.isInteger(maxConcurrency) || maxConcurrency < 1) {
			throw new RangeError(`maxConcurrency must be a positive integer, received ${maxConcurrency}`);
		}
		this.maxConcurrency = maxConcurrency;
	}

	/** Executes `task` while respecting the configured concurrency ceiling. */
	async run<T>(task: () => Promise<T>): Promise<T> {
		if (this.active >= this.maxConcurrency) {
			await new Promise<void>((resolve) => {
				this.queue.push(resolve);
			});
		}

		this.active++;
		try {
			return await task();
		} finally {
			this.active--;
			const next = this.queue.shift();
			if (next) {
				next();
			}
		}
	}
}
