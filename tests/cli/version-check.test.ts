import {
	mkdtemp,
	rm,
	writeFile,
} from "node:fs/promises";
import {
	tmpdir,
} from "node:os";
import {
	join,
} from "node:path";

import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	checkForUpdate,
	isNewerVersion,
	type UpdateCheckDependencies,
} from "@/cli/index.ts";



const CACHE_FILE = ".update-check.json";



function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), { status });
}

/** Base deps with an empty `env`, so the `DIFFLUX_NO_UPDATE_CHECK` set by the test preload never disables the check. */
function enabled(extra: UpdateCheckDependencies = {}): UpdateCheckDependencies {
	return { env: {}, ...extra };
}

describe("version check", () => {
	it("compares dotted versions", () => {
		expect(isNewerVersion("1.0.0", "1.0.1")).toBe(true);
		expect(isNewerVersion("1.0.0", "1.1.0")).toBe(true);
		expect(isNewerVersion("1.9.0", "2.0.0")).toBe(true);
		expect(isNewerVersion("1.0.0", "1.0.0")).toBe(false);
		expect(isNewerVersion("2.0.0", "1.9.9")).toBe(false);
		expect(isNewerVersion("1.0", "1.0.1")).toBe(true);
		expect(isNewerVersion("1.2.3", "1.2.3-beta")).toBe(false);
	});

	it("skips the request entirely when DIFFLUX_NO_UPDATE_CHECK is set", async () => {
		const dir = await mkdtemp(join(tmpdir(), "difflux-update-"));
		try {
			let called = false;
			const fetchFn = (): Promise<Response> => {
				called = true;
				return Promise.resolve(jsonResponse({ tag_name: "v2.0.0" }));
			};
			expect(await checkForUpdate(dir, "1.0.0", { fetchFn, env: { DIFFLUX_NO_UPDATE_CHECK: "1" } })).toBeUndefined();
			expect(called).toBe(false);
			// An empty value leaves the check enabled.
			expect(await checkForUpdate(dir, "1.0.0", { fetchFn, env: { DIFFLUX_NO_UPDATE_CHECK: "" }, now: () => 1 })).toBe("2.0.0");
			expect(called).toBe(true);
		} finally {
			await rm(dir, { recursive: true, force: true });
		}
	});

	it("fetches a newer version, caches it, and serves the cache within the TTL window", async () => {
		const dir = await mkdtemp(join(tmpdir(), "difflux-update-"));
		try {
			let calls = 0;
			const fetchFn = (): Promise<Response> => {
				calls++;
				return Promise.resolve(jsonResponse({ tag_name: "v9.9.9" }));
			};
			const first = await checkForUpdate(dir, "1.0.0", enabled({ fetchFn, now: () => 10_000 }));
			expect(first).toBe("9.9.9");
			expect(calls).toBe(1);
			const cached = JSON.parse(await Bun.file(join(dir, CACHE_FILE)).text()) as { checkedAt: number; latestVersion?: string };
			expect(cached).toEqual({ checkedAt: 10_000, latestVersion: "9.9.9" });

			// Within an hour of the cached check: no second request.
			const second = await checkForUpdate(dir, "1.0.0", enabled({ fetchFn, now: () => 10_000 + 3_000_000 }));
			expect(second).toBe("9.9.9");
			expect(calls).toBe(1);

			// Current version already matches the cached latest: no notice.
			const upToDate = await checkForUpdate(dir, "9.9.9", enabled({ fetchFn, now: () => 10_000 + 3_000_000 }));
			expect(upToDate).toBeUndefined();
			expect(calls).toBe(1);

			// After the TTL: a fresh request runs.
			const third = await checkForUpdate(dir, "1.0.0", enabled({ fetchFn, now: () => 10_000 + 3_700_000 }));
			expect(third).toBe("9.9.9");
			expect(calls).toBe(2);
		} finally {
			await rm(dir, { recursive: true, force: true });
		}
	});

	it("swallows request failures, throttling the next attempt via the cached timestamp", async () => {
		const dir = await mkdtemp(join(tmpdir(), "difflux-update-"));
		try {
			let calls = 0;
			const failing = (): Promise<Response> => {
				calls++;
				return Promise.reject(new Error("offline"));
			};
			const latest = await checkForUpdate(dir, "1.0.0", enabled({ fetchFn: failing, now: () => 5_000 }));
			expect(latest).toBeUndefined();
			expect(calls).toBe(1);
			const cached = JSON.parse(await Bun.file(join(dir, CACHE_FILE)).text()) as { checkedAt: number; latestVersion?: string };
			expect(cached).toEqual({ checkedAt: 5_000 });

			// A fresh failure cache still throttles the next call within the TTL.
			const again = await checkForUpdate(dir, "1.0.0", enabled({ fetchFn: failing, now: () => 5_000 + 1_000 }));
			expect(again).toBeUndefined();
			expect(calls).toBe(1);
		} finally {
			await rm(dir, { recursive: true, force: true });
		}
	});

	it("treats a non-OK response and a corrupt cache file as no update", async () => {
		const dir = await mkdtemp(join(tmpdir(), "difflux-update-"));
		try {
			await writeFile(join(dir, CACHE_FILE), "{ not json");
			let calls = 0;
			const notFound = (): Promise<Response> => {
				calls++;
				return Promise.resolve(jsonResponse({ message: "Not Found" }, 404));
			};
			const latest = await checkForUpdate(dir, "1.0.0", enabled({ fetchFn: notFound, now: () => 1 }));
			expect(latest).toBeUndefined();
			expect(calls).toBe(1);
		} finally {
			await rm(dir, { recursive: true, force: true });
		}
	});

	it("treats a blank or missing tag_name as no update", async () => {
		const dir = await mkdtemp(join(tmpdir(), "difflux-update-"));
		try {
			const blank = await checkForUpdate(dir, "1.0.0", enabled({ fetchFn: () => Promise.resolve(jsonResponse({ tag_name: "  " })), now: () => 1 }));
			expect(blank).toBeUndefined();
			const missing = await checkForUpdate(dir, "1.0.0", enabled({ fetchFn: () => Promise.resolve(jsonResponse({})), now: () => 7_000_000 }));
			expect(missing).toBeUndefined();
		} finally {
			await rm(dir, { recursive: true, force: true });
		}
	});

	it("ignores a future-dated cache and re-fetches", async () => {
		const dir = await mkdtemp(join(tmpdir(), "difflux-update-"));
		try {
			await writeFile(join(dir, CACHE_FILE), JSON.stringify({ checkedAt: 1_000_000, latestVersion: "0.0.1" }));
			const latest = await checkForUpdate(dir, "1.0.0", enabled({
				fetchFn: () => Promise.resolve(jsonResponse({ tag_name: "2.0.0" })),
				now: () => 500_000,
			}));
			expect(latest).toBe("2.0.0");
		} finally {
			await rm(dir, { recursive: true, force: true });
		}
	});

	it("still reports an update when the cache file cannot be written", async () => {
		const dir = await mkdtemp(join(tmpdir(), "difflux-update-"));
		try {
			// A regular file used as the output directory makes the cache write (<file>/.update-check.json) fail.
			const filePath = join(dir, "not-a-dir");
			await writeFile(filePath, "x");
			const latest = await checkForUpdate(filePath, "1.0.0", enabled({
				fetchFn: () => Promise.resolve(jsonResponse({ tag_name: "2.0.0" })),
				now: () => 1,
			}));
			expect(latest).toBe("2.0.0");
		} finally {
			await rm(dir, { recursive: true, force: true });
		}
	});

	it("swallows unexpected errors from the resolver", async () => {
		const latest = await checkForUpdate("/tmp/difflux-unused", "1.0.0", enabled({
			fetchFn: () => Promise.resolve(jsonResponse({ tag_name: "2.0.0" })),
			now: () => {
				throw new Error("clock failure");
			},
		}));
		expect(latest).toBeUndefined();
	});
});
