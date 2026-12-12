import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	formatDoctorReport,
	runDoctor,
} from "@/cli/index.ts";



describe("doctor command", () => {
	it("reports binary status and reachable LLM endpoint", async () => {
		const report = await runDoctor(2000, {
			which: (bin) => `/usr/bin/${bin}`,
			getBinaryVersion: (bin) => Promise.resolve(`${bin} 1.0.0`),
			fetchFn: (url) => {
				expect(url).toBe("http://localhost:11434/v1/models");
				return Promise.resolve(new Response("{\"data\":[]}", { status: 200 }));
			},
			env: {
				LLM_BASE_URL: "http://localhost:11434",
				LLM_MODEL: "llama3",
			},
		});

		expect(report.allBinariesAvailable).toBe(true);
		expect(report.binaries).toHaveLength(5);
		expect(report.llm.configured).toBe(true);
		expect(report.llm.reachable).toBe(true);

		const text = Bun.stripANSI(formatDoctorReport(report));
		expect(text).toContain("[OK]   nmap");
		expect(text).toContain("[OK]   ffuf");
		expect(text).toContain("[OK]   httpx");
		expect(text).toContain("[OK]   Reachable");
	});

	it("handles missing binaries and unconfigured LLM cleanly", async () => {
		const report = await runDoctor(2000, {
			which: (bin) => (bin === "nmap" ? "/usr/bin/nmap" : null),
			getBinaryVersion: () => Promise.resolve("Nmap 7.95"),
			env: {},
		});

		expect(report.allBinariesAvailable).toBe(false);
		expect(report.binaries.find((b) => b.name === "nmap")?.available).toBe(true);
		expect(report.binaries.find((b) => b.name === "katana")?.available).toBe(false);
		expect(report.llm.configured).toBe(false);
		expect(report.llm.reachable).toBe(false);

		const text = Bun.stripANSI(formatDoctorReport(report));
		expect(text).toContain("[MISS] katana");
		expect(text).toContain("[OPT]  httpx");
		expect(text).toContain("[INFO]");
	});

	it("handles version check failures, non-200 LLM responses, and network errors", async () => {
		const non200 = await runDoctor(2000, {
			which: () => "/usr/bin/tool",
			getBinaryVersion: () => Promise.reject(new Error("permission denied")),
			fetchFn: (url) => {
				expect(url).toBe("http://llm.local/v1/models");
				return Promise.resolve(new Response("unauthorized", { status: 401 }));
			},
			env: { LLM_BASE_URL: "http://llm.local/v1/" },
		});

		expect(non200.allBinariesAvailable).toBe(true);
		expect(non200.binaries[0]?.error).toContain("permission denied");
		expect(non200.llm.reachable).toBe(false);
		expect(non200.llm.statusCode).toBe(401);
		expect(Bun.stripANSI(formatDoctorReport(non200))).toContain("[WARN]");

		const netErr = await runDoctor(2000, {
			which: () => "/usr/bin/tool",
			getBinaryVersion: () => Promise.resolve(undefined),
			fetchFn: () => Promise.reject(new Error("ECONNREFUSED")),
			env: { LLM_BASE_URL: "http://llm.local", LLM_API_KEY: "secret" },
		});
		expect(netErr.llm.reachable).toBe(false);
		expect(netErr.llm.message).toContain("ECONNREFUSED");
	});

	it("delegates model listing to models helper and renders it in report", async () => {
		const report = await runDoctor(2000, {
			which: (bin) => `/usr/bin/${bin}`,
			getBinaryVersion: (bin) => Promise.resolve(`${bin} 1.0.0`),
			fetchFn: () => Promise.resolve(new Response(JSON.stringify({
				data: [{ id: "qwen2.5:14b" }, { id: "llama3.1:latest" }],
			}), { status: 200 })),
			env: {
				LLM_BASE_URL: "http://localhost:11434",
				LLM_MODEL: "llama3.1:latest",
			},
		});

		const text = Bun.stripANSI(formatDoctorReport(report));
		expect(text).toContain("Models:");
		expect(text).toContain("* llama3.1:latest (selected)");
	});

	it("exercises real defaultGetBinaryVersion path via runDoctor", async () => {
		const nmapPath = Bun.which("nmap");
		const report = await runDoctor(2000, {
			which: (bin) => (bin === "nmap" ? nmapPath : null),
			env: {},
		});
		expect(report.binaries).toHaveLength(5);
		const nmap = report.binaries.find((b) => b.name === "nmap");
		if (nmapPath) {
			expect(nmap?.available).toBe(true);
			expect(nmap?.version).toContain("Nmap");
		} else {
			expect(nmap?.available).toBe(false);
		}
	});
});
