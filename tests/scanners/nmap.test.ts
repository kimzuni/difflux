import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	parseNmapXml,
	runNmapScan,
} from "@/scanners/index.ts";



const SAMPLE_NMAP_XML = `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV -Pn --open -oX - app.local">
	<host>
		<address addr="127.0.0.1" addrtype="ipv4"/>
		<hostnames>
			<hostname name="app.local" type="user"/>
		</hostnames>
		<ports>
			<port protocol="tcp" portid="22">
				<state state="open" reason="syn-ack"/>
				<service name="ssh" product="OpenSSH" version="9.6p1" extrainfo="Ubuntu Linux">
					<cpe>cpe:/a:openbsd:openssh:9.6p1</cpe>
				</service>
			</port>
			<port protocol="tcp" portid="80">
				<state state="open" reason="syn-ack"/>
				<service name="http" product="nginx" version="1.25.4">
					<cpe>cpe:/a:igor_sysoev:nginx:1.25.4</cpe>
				</service>
			</port>
			<port protocol="tcp" portid="8443">
				<state state="open" reason="syn-ack"/>
				<service name="http" product="Apache httpd" version="2.4.58" tunnel="ssl"/>
			</port>
			<port protocol="tcp" portid="3306">
				<state state="closed" reason="reset"/>
				<service name="mysql"/>
			</port>
		</ports>
	</host>
</nmaprun>`;



describe("nmap XML parser and runner", () => {
	it("extracts open services, HTTP/HTTPS schemes, banners, and technologies", () => {
		const services = parseNmapXml(SAMPLE_NMAP_XML);
		expect(services).toHaveLength(3);

		const ssh = services.find((s) => s.port === 22);
		expect(ssh?.host).toBe("app.local");
		expect(ssh?.isHttp).toBe(false);
		expect(ssh?.banner).toBe("OpenSSH 9.6p1 Ubuntu Linux");
		expect(ssh?.technologies).toContain("openssh");

		const http = services.find((s) => s.port === 80);
		expect(http?.isHttp).toBe(true);
		expect(http?.scheme).toBe("http");
		expect(http?.technologies).toContain("nginx");

		const https = services.find((s) => s.port === 8443);
		expect(https?.isHttp).toBe(true);
		expect(https?.scheme).toBe("https");
		expect(https?.product).toBe("Apache httpd");
	});

	it("returns empty array for empty XML and skips out-of-range ports", () => {
		expect(parseNmapXml("")).toEqual([]);
		const badPortXml = `<nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="99999"><state state="open"/></port></ports></host></nmaprun>`;
		expect(parseNmapXml(badPortXml)).toEqual([]);
	});

	it("invokes nmap with safe argument array and parses stdout", async () => {
		let capturedCmd: string[] = [];
		const result = await runNmapScan("app.local", {
			ports: "80,8443",
			timeoutMs: 5000,
			runCmd: (cmd) => {
				capturedCmd = cmd;
				return Promise.resolve({
					exitCode: 0,
					stdout: SAMPLE_NMAP_XML,
					stderr: "",
					timedOut: false,
				});
			},
		});

		expect(capturedCmd).toEqual(["nmap", "-sV", "-Pn", "--open", "-oX", "-", "-p", "80,8443", "app.local"]);
		expect(result.warnings).toEqual([]);
		expect(result.services).toHaveLength(3);

		let defaultCmd: string[] = [];
		await runNmapScan("app.local", {
			runCmd: (cmd) => {
				defaultCmd = cmd;
				return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
			},
		});
		expect(defaultCmd).toEqual(["nmap", "-sV", "-Pn", "--open", "-oX", "-", "--top-ports", "1000", "app.local"]);

		let topPortsCmd: string[] = [];
		await runNmapScan("app.local", {
			topPorts: 250,
			runCmd: (cmd) => {
				topPortsCmd = cmd;
				return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
			},
		});
		expect(topPortsCmd).toEqual(["nmap", "-sV", "-Pn", "--open", "-oX", "-", "--top-ports", "250", "app.local"]);
	});

	it("handles subprocess errors gracefully with warnings instead of throwing", async () => {
		const result = await runNmapScan("app.local", {
			runCmd: () => Promise.reject(new Error("spawn ENOENT")),
		});

		expect(result.services).toEqual([]);
		expect(result.warnings[0]).toContain("spawn ENOENT");

		const nonZero = await runNmapScan("app.local", {
			runCmd: () => Promise.resolve({ exitCode: 1, stdout: "", stderr: "failed", timedOut: false }),
		});
		expect(nonZero.services).toEqual([]);
		expect(nonZero.warnings[0]).toContain("exited with code 1");
	});
});
