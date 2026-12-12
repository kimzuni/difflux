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
	{ name: "sql-drop", pattern: /\bdrop\s+(?:table|database|schema|user|view|index)\b/i },
	{ name: "sql-truncate", pattern: /\btruncate\s+(?:table\s+)?[\w"`[]/i },
	{ name: "sql-delete", pattern: /\bdelete\s+from\b/i },
	{ name: "sql-update", pattern: /\bupdate\s+\S+\s+set\b/i },
	{ name: "sql-write", pattern: /\b(?:insert\s+into|merge\s+into|create\s+(?:table|user)|into\s+(?:out|dump)file)\b/i },
	{ name: "sql-alter", pattern: /\balter\s+(?:table|database|system)\b/i },
	{ name: "sql-shutdown", pattern: /\b(?:xp_cmdshell|shutdown\s+with\s+nowait)\b/i },
	{ name: "shell-rm", pattern: /\brm\s+\S+/i },
	{ name: "shell-disk-wipe", pattern: /\b(?:mkfs(?:\.[a-z0-9]+)?|dd\s+if=|shred\s+)\b/i },
	{ name: "shell-fork-bomb", pattern: /:\(\)\s*\{[^}]*:\s*\|\s*:&/ },
	{ name: "shell-power", pattern: /\b(?:shutdown|reboot|poweroff|halt)\b/i },
	{ name: "reverse-shell", pattern: /\/dev\/(?:tcp|udp)\/|\b(?:nc|ncat|netcat)\b[^\r\n]*\s-[a-z]*e\b|\b(?:bash|sh)\s+-i\b|\bsocket\s*\.\s*(?:socket|connect)\s*\(/i },
	{ name: "file-write", pattern: /\b(?:tee|touch)\s+\S+|\b(?:echo|printf|cat)\b[^\r\n]*>{1,2}\s*\S+|\b(?:writeFile(?:Sync)?|file_put_contents)\s*\(|\bopen\s*\([^\r\n]*["'][wa][b+]?["']/i },
];



/** Normalizes common URL/JSON encodings and SQL comments before deterministic policy checks. */
export function normalizeSafetyInput(value: string): string {
	let normalized = value;
	for (let pass = 0; pass < 3; pass++) {
		normalized = normalized
			.replace(/%([a-f\d]{2})/gi, (_, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)))
			.replace(/\\u([a-f\d]{4})/gi, (_, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)));
	}
	return normalized.replace(/\+/g, " ").replace(/\/\*[\s\S]*?\*\//g, " ");
}

/**
 * Ensures a probe payload does not contain destructive SQL or shell commands.
 * @throws {DestructivePayloadError} If `payload` matches any blocked destructive pattern.
 */
export function assertNonDestructivePayload(payload: string): void {
	const normalized = normalizeSafetyInput(payload);
	for (const rule of DESTRUCTIVE_PATTERNS) {
		if (rule.pattern.test(payload) || rule.pattern.test(normalized)) {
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
