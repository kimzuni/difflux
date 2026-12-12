import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	parseNmapXml,
	runNmapScan,
	SAFE_NMAP_SCRIPTS,
} from "@/scanners/index.ts";



const SAMPLE_NMAP_XML = `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV -Pn --open -oX - app.local">
	<host>
		<address addr="127.0.0.1" addrtype="ipv4"/>
		<hostnames>
			<hostname name="app.local" type="user"/>
		</hostnames>
		<ports>
			<port protocol="tcp" portid="21">
				<state state="open" reason="syn-ack"/>
				<service name="ftp"/>
				<script id="banner" output="220 ProFTPD Server ready."/>
				<script id="ftp-anon" output="Anonymous FTP login allowed (FTP code 230)"/>
			</port>
			<port protocol="tcp" portid="22">
				<state state="open" reason="syn-ack"/>
				<service name="ssh" product="OpenSSH" version="9.6p1" extrainfo="Ubuntu Linux">
					<cpe>cpe:/a:openbsd:openssh:9.6p1</cpe>
				</service>
				<script id="ssh-auth-methods" output="Supported authentication methods:&#xa;  publickey&#xa;  password&#xa;  Banner: -&#45;&#45;&#xa;~ welcome ~">
					<table key="Supported authentication methods">
						<elem>publickey</elem>
						<elem>password</elem>
					</table>
					<elem key="Banner">-&#45;&#45;&#xa;~ welcome ~</elem>
				</script>
				<script id="ssh2-enum-algos" output="kex_algorithms: (2)">
					<table key="kex_algorithms">
						<elem>diffie-hellman-group1-sha1</elem>
						<elem>curve25519-sha256</elem>
					</table>
					<table key="compression_algorithms">
						<elem>none</elem>
						<elem>zlib@openssh.com</elem>
					</table>
				</script>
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
	it("extracts open services, HTTP/HTTPS schemes, banners, NSE script metadata, and technologies", () => {
		const services = parseNmapXml(SAMPLE_NMAP_XML);
		expect(services).toHaveLength(4);

		const ftp = services.find((s) => s.port === 21);
		expect(ftp?.isHttp).toBe(false);
		expect(ftp?.banner).toBe("220 ProFTPD Server ready.");
		expect(ftp?.metadata?.ftpAnonymousAllowed).toBe(true);

		const ssh = services.find((s) => s.port === 22);
		expect(ssh?.host).toBe("app.local");
		expect(ssh?.isHttp).toBe(false);
		expect(ssh?.banner).toBe("OpenSSH 9.6p1 Ubuntu Linux");
		expect(ssh?.technologies).toContain("openssh");
		expect(ssh?.metadata?.sshAuthMethods).toEqual(["publickey", "password"]);
		expect(ssh?.metadata?.sshWeakAlgorithms).toEqual(["diffie-hellman-group1-sha1"]);
		expect(ssh?.metadata?.scripts?.["ssh-auth-methods"]).toBe("Supported authentication methods:\n  publickey\n  password\n  Banner: ---\n~ welcome ~");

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

	it("preserves IPv4 address over reverse-DNS/hosts PTR hostnames while honoring type=user hostnames", () => {
		const ptrXml = `<nmaprun><host><address addr="192.168.56.114" addrtype="ipv4"/><hostnames><hostname name="victim.local" type="PTR"/></hostnames><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports></host></nmaprun>`;
		const services = parseNmapXml(ptrXml, "192.168.56.114");
		expect(services).toHaveLength(1);
		expect(services[0]?.host).toBe("192.168.56.114");
		expect(services[0]?.port).toBe(80);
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

		const defaultScriptArg = SAFE_NMAP_SCRIPTS.join(",");
		expect(capturedCmd).toEqual(["nmap", "-sV", "-Pn", "--open", "-oX", "-", "--script", defaultScriptArg, "-p", "80,8443", "app.local"]);
		expect(result.warnings).toEqual([]);
		expect(result.services).toHaveLength(4);

		let defaultCmd: string[] = [];
		await runNmapScan("app.local", {
			runCmd: (cmd) => {
				defaultCmd = cmd;
				return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
			},
		});
		expect(defaultCmd).toEqual(["nmap", "-sV", "-Pn", "--open", "-oX", "-", "--script", defaultScriptArg, "--top-ports", "1000", "app.local"]);

		let noScriptCmd: string[] = [];
		await runNmapScan("app.local", {
			topPorts: 250,
			scripts: [],
			runCmd: (cmd) => {
				noScriptCmd = cmd;
				return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
			},
		});
		expect(noScriptCmd).toEqual(["nmap", "-sV", "-Pn", "--open", "-oX", "-", "--top-ports", "250", "app.local"]);

		let caught: unknown;
		try {
			await runNmapScan("app.local", {
				scripts: ["ssh-brute"],
				runCmd: () => Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false }),
			});
		} catch (error) {
			caught = error;
		}
		expect(caught).toBeInstanceOf(Error);
		expect((caught as Error).message).toContain("Disallowed Nmap NSE script");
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
