import {
	mkdtemp,
	readFile,
	rm,
} from "node:fs/promises";
import {
	tmpdir,
} from "node:os";
import {
	dirname,
	join,
	resolve,
} from "node:path";

import {
	afterAll,
	beforeAll,
	describe,
	expect,
	it,
} from "bun:test";

import {
	BUNDLED_WORDLIST_ENV,
	DEFAULT_WORDLIST_URL,
	ensureWordlistFile,
	fileExists,
	resolveDefaultWordlistPath,
	syncBundledWordlist,
} from "@/scanners/index.ts";



describe("wordlist resolver, container bundled sync, and remote fallback", () => {
	let tempDir = "";
	let localWordlist = "";
	let bundledWordlist = "";

	beforeAll(async () => {
		tempDir = await mkdtemp(join(tmpdir(), "difflux-wordlist-test-"));
		localWordlist = join(tempDir, "wordlists", "common.txt");
		bundledWordlist = join(tempDir, "bundled", "common.txt");
		await Bun.write(localWordlist, "portal\nstatus\n");
		await Bun.write(bundledWordlist, "admin\nhealth\n");
	});

	afterAll(async () => {
		await rm(tempDir, { recursive: true, force: true });
	});

	it("checks file existence and resolves default wordlist candidates in priority order", async () => {
		expect(await fileExists(localWordlist)).toBe(true);
		expect(await fileExists(join(tempDir, "missing.txt"))).toBe(false);

		expect(await resolveDefaultWordlistPath(tempDir)).toBe(localWordlist);

		const emptyCwd = join(tempDir, "empty-cwd");
		expect(await resolveDefaultWordlistPath(emptyCwd, () => Promise.resolve(false), {})).toBe(
			join(emptyCwd, "wordlists", "common.txt"),
		);

		expect(await resolveDefaultWordlistPath(
			emptyCwd,
			(p) => Promise.resolve(p === bundledWordlist),
			{ [BUNDLED_WORDLIST_ENV]: bundledWordlist },
		)).toBe(bundledWordlist);
	});

	it("syncs bundled wordlist into wordlists/common.txt only when running inside a container", async () => {
		const outside = await syncBundledWordlist({ cwd: join(tempDir, "host-run"), env: {} });
		expect(outside).toBeNull();

		const missingSource = await syncBundledWordlist({
			cwd: join(tempDir, "missing-src"),
			env: { [BUNDLED_WORDLIST_ENV]: join(tempDir, "no-such-bundle.txt") },
		});
		expect(missingSource).toBeNull();

		const copyCwd = join(tempDir, "container-copy");
		const copied = await syncBundledWordlist({
			cwd: copyCwd,
			env: { [BUNDLED_WORDLIST_ENV]: bundledWordlist },
		});
		const expectedTarget = join(copyCwd, "wordlists", "common.txt");
		expect(copied).toBe(expectedTarget);
		expect(await readFile(expectedTarget, "utf8")).toBe("admin\nhealth\n");

		// Calling again returns existing file without overwriting
		await Bun.write(expectedTarget, "custom-entry\n");
		const existing = await syncBundledWordlist({
			cwd: copyCwd,
			env: { [BUNDLED_WORDLIST_ENV]: bundledWordlist },
		});
		expect(existing).toBe(expectedTarget);
		expect(await readFile(expectedTarget, "utf8")).toBe("custom-entry\n");

		// When target path cannot be written, falls back to bundledPath safely
		const blockedCwd = join(tempDir, "blocked-copy");
		await Bun.write(join(blockedCwd, "wordlists"), "file-blocker");
		const fallback = await syncBundledWordlist({
			cwd: blockedCwd,
			env: { [BUNDLED_WORDLIST_ENV]: bundledWordlist },
		});
		expect(fallback).toBe(bundledWordlist);
	});

	it("returns explicit paths when present and throws when explicit path is missing", async () => {
		expect(await ensureWordlistFile({ explicitPath: localWordlist })).toEqual({ path: localWordlist });

		let caught: unknown;
		try {
			await ensureWordlistFile({ explicitPath: join(tempDir, "nope.txt") });
		} catch (error) {
			caught = error;
		}
		expect(caught).toBeInstanceOf(Error);
		expect((caught as Error).message).toContain("Wordlist file not found");
	});

	it("uses local cwd, execPath, or container bundled wordlist before downloading", async () => {
		expect(await ensureWordlistFile({ cwd: tempDir, env: {} })).toEqual({ path: localWordlist });

		const execCandidate = resolve(dirname(process.execPath), "wordlists", "common.txt");
		const fromExec = await ensureWordlistFile({
			cwd: join(tempDir, "no-local"),
			env: {},
			fileExistsFn: (p) => Promise.resolve(p === execCandidate),
		});
		expect(fromExec).toEqual({ path: execCandidate });

		const containerCwd = join(tempDir, "ensure-container");
		const fromContainer = await ensureWordlistFile({
			cwd: containerCwd,
			env: { [BUNDLED_WORDLIST_ENV]: bundledWordlist },
		});
		expect(fromContainer).toEqual({ path: join(containerCwd, "wordlists", "common.txt") });
	});

	it("downloads DEFAULT_WORDLIST_URL directly into wordlists/common.txt when no local or bundled file exists", async () => {
		const dlCwd = join(tempDir, "download-target");
		let requestedUrl = "";
		const downloaded = await ensureWordlistFile({
			cwd: dlCwd,
			env: {},
			fetchFn: (url) => {
				requestedUrl = url;
				return Promise.resolve(new Response("admin\nlogin\napi\n", { status: 200 }));
			},
		});

		const expectedTarget = join(dlCwd, "wordlists", "common.txt");
		expect(requestedUrl).toBe(DEFAULT_WORDLIST_URL);
		expect(downloaded).toEqual({ path: expectedTarget });
		expect(await readFile(expectedTarget, "utf8")).toBe("admin\nlogin\napi\n");

		let fetchCalled = false;
		const reused = await ensureWordlistFile({
			cwd: dlCwd,
			env: {},
			fetchFn: () => {
				fetchCalled = true;
				return Promise.reject(new Error("should not fetch"));
			},
		});
		expect(fetchCalled).toBe(false);
		expect(reused).toEqual({ path: expectedTarget });
	});

	it("degrades gracefully with warnings when fallback download fails or returns empty content", async () => {
		const non200 = await ensureWordlistFile({
			cwd: join(tempDir, "no-local-1"),
			env: {},
			fileExistsFn: () => Promise.resolve(false),
			fetchFn: () => Promise.resolve(new Response("not found", { status: 404 })),
		});
		expect(non200.path).toBeNull();
		expect(non200.warning).toContain("HTTP 404");

		const emptyBody = await ensureWordlistFile({
			cwd: join(tempDir, "no-local-2"),
			env: {},
			fileExistsFn: () => Promise.resolve(false),
			fetchFn: () => Promise.resolve(new Response("   \n", { status: 200 })),
		});
		expect(emptyBody.path).toBeNull();
		expect(emptyBody.warning).toContain("empty content");

		const netErr = await ensureWordlistFile({
			cwd: join(tempDir, "no-local-3"),
			env: {},
			fileExistsFn: () => Promise.resolve(false),
			fetchFn: () => Promise.reject(new Error("offline")),
		});
		expect(netErr.path).toBeNull();
		expect(netErr.warning).toContain("offline");
	});
});
