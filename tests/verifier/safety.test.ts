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

	it("blocks encoded writes, SQL updates, destructive commands, and reverse-shell indicators", () => {
		for (const payload of [
			"UPDATE items SET value=1",
			"UPDATE/**/items/**/SET value=1",
			"TRUNCATE items",
			"INSERT INTO items VALUES (1)",
			"SELECT value INTO OUTFILE 'marker'",
			"%2544ROP%2520TABLE%2520items",
			"DROP+TABLE+items",
			"rm marker",
			"reboot",
			"mkfs.ext4",
			"/dev/tcp/",
			"socket.connect(",
			"bash -i",
			"nc -e",
			"tee marker",
			"echo marker > output",
			"writeFile(",
			"open('marker', 'w+')",
		]) {
			expect(() => assertNonDestructivePayload(payload)).toThrow(DestructivePayloadError);
		}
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
