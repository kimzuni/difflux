import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	assertNonDestructivePayload,
	ConcurrencyLimiter,
	DestructivePayloadError,
} from "@/verifier/index.ts";



describe("safety guardrails", () => {
	it("blocks destructive SQL and shell payloads while allowing non-destructive probes", () => {
		expect(() => assertNonDestructivePayload("1; DROP TABLE users;--")).toThrow(DestructivePayloadError);
		expect(() => assertNonDestructivePayload("$(rm -rf /tmp/test)")).toThrow(DestructivePayloadError);
		expect(() => assertNonDestructivePayload(":(){ :|:& };:")).toThrow(DestructivePayloadError);

		expect(() => assertNonDestructivePayload("' OR '1'='1")).not.toThrow();
		expect(() => assertNonDestructivePayload("difflux_xss_probe_123")).not.toThrow();
	});

	it("enforces max concurrency ceiling in ConcurrencyLimiter", async () => {
		expect(() => new ConcurrencyLimiter(0)).toThrow(RangeError);
		const limiter = new ConcurrencyLimiter(2);
		let active = 0;
		let peak = 0;

		const tasks = Array.from({ length: 6 }, () => limiter.run(async () => {
			active++;
			peak = Math.max(peak, active);
			await Bun.sleep(10);
			active--;
			return true;
		}));

		const results = await Promise.all(tasks);
		expect(results).toHaveLength(6);
		expect(peak).toBeLessThanOrEqual(2);
	});
});
