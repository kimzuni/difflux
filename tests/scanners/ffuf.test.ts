import {
	access,
	mkdtemp,
	rm,
} from "node:fs/promises";
import {
	tmpdir,
} from "node:os";
import {
	join,
} from "node:path";

import {
	afterAll,
	beforeAll,
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildFfufArgs,
	parseFfufJson,
	runFfufScan,
} from "@/scanners/index.ts";



const SAMPLE_FFUF_JSON = JSON.stringify({
	results: [
		{
			"url": "http://app.local:8080/portal",
			"status": 200,
			"length": 1024,
			"redirectlocation": "",
			"content-type": "text/html; charset=utf-8",
		},
		{
			url: "http://app.local:8080/portal",
			status: 200,
			length: 1024,
		},
		{
			url: "http://app.local:8080/private?next=1",
			status: 403,
			length: 256,
			redirectlocation: "http://app.local:8080/login",
		},
		{
			url: "http://app.local:8080/assets/logo.png",
			status: 200,
			length: 4096,
		},
		{
			url: "not a valid url",
			status: 200,
			length: 10,
		},
	],
});



describe("ffuf hidden path scanner", () => {
	let tempDir = "";
	let tempWordlist = "";

	beforeAll(async () => {
		tempDir = await mkdtemp(join(tmpdir(), "difflux-ffuf-test-"));
		tempWordlist = join(tempDir, "wordlists", "common.txt");
		await Bun.write(tempWordlist, "portal\nprivate\n");
	});

	afterAll(async () => {
		await rm(tempDir, { recursive: true, force: true });
	});

	it("builds safe argument vectors with FUZZ target, auto-calibration, bounds, headers, and cookies", () => {
		const args = buildFfufArgs("http://app.local:8080///", "/tmp/wl.txt", "/tmp/out.json", {
			threads: 10,
			maxTimeSec: 15,
			headers: { Authorization: "Bearer tok" },
			cookies: ["sid=abc"],
		});

		expect(args).toEqual([
			"ffuf",
			"-u",
			"http://app.local:8080/FUZZ",
			"-w",
			"/tmp/wl.txt",
			"-ac",
			"-t",
			"10",
			"-maxtime",
			"15",
			"-s",
			"-of",
			"json",
			"-o",
			"/tmp/out.json",
			"-e",
			".php,.html,.txt,.bak",
			"-H",
			"Authorization: Bearer tok",
			"-H",
			"Cookie: sid=abc",
		]);
	});

	it("parses ffuf JSON results into deduplicated EndpointNodes and skips static assets or invalid input", () => {
		const endpoints = parseFfufJson(SAMPLE_FFUF_JSON);
		expect(endpoints).toHaveLength(2);

		const portal = endpoints[0];
		expect(portal?.url).toBe("http://app.local:8080/portal");
		expect(portal?.statusCode).toBe(200);
		expect(portal?.authRequired).toBe(false);
		expect(portal?.contentType).toBe("text/html; charset=utf-8");
		expect(portal?.tags).toEqual([]);
		expect(portal?.source).toBe("ffuf");

		const priv = endpoints[1];
		expect(priv?.path).toBe("/private");
		expect(priv?.queryParams).toEqual(["next"]);
		expect(priv?.statusCode).toBe(403);
		expect(priv?.authRequired).toBe(true);
		expect(priv?.headers.location).toBe("http://app.local:8080/login");
		expect(priv?.tags).toEqual([]);

		expect(parseFfufJson("")).toEqual([]);
		expect(parseFfufJson("{bad json")).toEqual([]);
		expect(parseFfufJson(JSON.stringify({ results: null }))).toEqual([]);
		expect(parseFfufJson(JSON.stringify({ results: "invalid" }))).toEqual([]);
	});

	it("runs ffuf, parses JSON output file, and deletes the temporary file in finally", async () => {
		let capturedOutFile = "";
		const res = await runFfufScan("http://app.local:8080", {
			wordlistPath: tempWordlist,
			whichFn: () => "/usr/local/bin/ffuf",
			runCmd: async (cmd) => {
				const outIdx = cmd.indexOf("-o");
				capturedOutFile = cmd[outIdx + 1] ?? "";
				await Bun.write(capturedOutFile, SAMPLE_FFUF_JSON);
				return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
			},
		});

		expect(res.skipped).toBe(false);
		expect(res.warnings).toEqual([]);
		expect(res.endpoints).toHaveLength(2);
		expect(capturedOutFile).toContain("difflux-ffuf-");

		let existsAfterCleanup = true;
		try {
			await access(capturedOutFile);
		} catch {
			existsAfterCleanup = false;
		}
		expect(existsAfterCleanup).toBe(false);
	});

	it("gracefully skips when ffuf binary or wordlist is missing, and handles timeouts/errors without throwing", async () => {
		const missingBin = await runFfufScan("http://app.local:8080", {
			whichFn: () => null,
		});
		expect(missingBin.skipped).toBe(true);
		expect(missingBin.endpoints).toEqual([]);
		expect(missingBin.warnings[0]).toContain("ffuf binary not found");

		let missingWlError: unknown;
		try {
			await runFfufScan("http://app.local:8080", {
				wordlistPath: join(tempDir, "does-not-exist.txt"),
				whichFn: () => "/usr/local/bin/ffuf",
			});
		} catch (error) {
			missingWlError = error;
		}
		expect(missingWlError).toBeInstanceOf(Error);
		expect((missingWlError as Error).message).toContain("Wordlist file not found");

		const defaultDownloadFailed = await runFfufScan("http://app.local:8080", {
			whichFn: () => "/usr/local/bin/ffuf",
			fileExistsFn: () => Promise.resolve(false),
			cwd: join(tempDir, "ffuf-dl-fail"),
			env: {},
			fetchFn: () => Promise.resolve(new Response("", { status: 503 })),
		});
		expect(defaultDownloadFailed.skipped).toBe(true);
		expect(defaultDownloadFailed.warnings[0]).toContain("HTTP 503");

		let downloadedWordlistUsed = "";
		const dlCwd = join(tempDir, "ffuf-dl-ok");
		const defaultDownloadOk = await runFfufScan("http://app.local:8080", {
			whichFn: () => "/usr/local/bin/ffuf",
			fileExistsFn: () => Promise.resolve(false),
			cwd: dlCwd,
			env: {},
			fetchFn: () => Promise.resolve(new Response("portal\n", { status: 200 })),
			runCmd: async (cmd) => {
				downloadedWordlistUsed = cmd[cmd.indexOf("-w") + 1] ?? "";
				const outFile = cmd[cmd.indexOf("-o") + 1] ?? "";
				await Bun.write(outFile, SAMPLE_FFUF_JSON);
				return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
			},
		});
		expect(defaultDownloadOk.skipped).toBe(false);
		expect(downloadedWordlistUsed).toBe(join(dlCwd, "wordlists", "common.txt"));
		expect(defaultDownloadOk.endpoints).toHaveLength(2);

		const emptyNonZero = await runFfufScan("http://app.local:8080", {
			wordlistPath: tempWordlist,
			whichFn: () => "/usr/local/bin/ffuf",
			runCmd: () => Promise.resolve({ exitCode: 1, stdout: "", stderr: "invalid target", timedOut: false }),
		});
		expect(emptyNonZero.skipped).toBe(false);
		expect(emptyNonZero.endpoints).toEqual([]);
		expect(emptyNonZero.warnings[0]).toContain("exited with code 1");

		const timedOutPartial = await runFfufScan("http://app.local:8080", {
			wordlistPath: tempWordlist,
			timeoutMs: 5000,
			whichFn: () => "/usr/local/bin/ffuf",
			runCmd: async (cmd) => {
				const outFile = cmd[cmd.indexOf("-o") + 1] ?? "";
				await Bun.write(outFile, SAMPLE_FFUF_JSON);
				return { exitCode: 143, stdout: "", stderr: "", timedOut: true };
			},
		});
		expect(timedOutPartial.endpoints).toHaveLength(2);
		expect(timedOutPartial.warnings[0]).toContain("timed out");

		const thrownErr = await runFfufScan("http://app.local:8080", {
			wordlistPath: tempWordlist,
			whichFn: () => "/usr/local/bin/ffuf",
			runCmd: () => Promise.reject(new Error("spawn failed")),
		});
		expect(thrownErr.endpoints).toEqual([]);
		expect(thrownErr.warnings[0]).toContain("ffuf execution failed: spawn failed");
	});
});
