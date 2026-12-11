import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	extractServiceMetadataFindings,
	parseNmapPortScripts,
	resolveSafeNmapScripts,
	SAFE_NMAP_SCRIPTS,
} from "@/scanners/index.ts";
import {
	type ServiceNode,
} from "@/types/index.ts";



describe("Nmap safe NSE script whitelist and parser", () => {
	it("returns default allowlist, normalizes valid subsets, and strictly blocks brute or unknown scripts", () => {
		expect(resolveSafeNmapScripts()).toEqual([...SAFE_NMAP_SCRIPTS]);
		expect(resolveSafeNmapScripts([])).toEqual([]);
		expect(resolveSafeNmapScripts([" Banner ", "ftp-anon", "banner", ""])).toEqual([
			"banner",
			"ftp-anon",
		]);

		expect(() => resolveSafeNmapScripts(["brute"])).toThrow(/Disallowed Nmap NSE script/);
		expect(() => resolveSafeNmapScripts(["ssh-brute", "ftp-brute"])).toThrow(/brute\/exploit/);
		expect(() => resolveSafeNmapScripts(["banner", "http-vuln-cve"])).toThrow("http-vuln-cve");
	});

	it("parses structured XML <table>/<elem> script outputs into ServiceScriptMetadata", () => {
		expect(parseNmapPortScripts(undefined)).toBeUndefined();
		expect(parseNmapPortScripts([])).toBeUndefined();
		expect(parseNmapPortScripts([{ "@_id": "banner", "@_output": "   " }])).toBeUndefined();

		const sshMeta = parseNmapPortScripts([
			{
				"@_id": "banner",
				"@_output": "SSH-2.0-OpenSSH_8.9p1",
			},
			{
				"@_id": "ssh-auth-methods",
				"@_output": "Supported authentication methods:\n  publickey\n  password",
				"table": [
					{
						"@_key": "Supported authentication methods",
						"elem": ["publickey", { "#text": "password" }],
					},
				],
			},
			{
				"@_id": "ssh2-enum-algos",
				"@_output": "kex_algorithms: (2)",
				"table": [
					{
						"@_key": "kex_algorithms",
						"elem": ["diffie-hellman-group1-sha1", "curve25519-sha256"],
					},
					{
						"@_key": "nested",
						"table": [
							{
								"@_key": "encryption_algorithms",
								"elem": ["aes128-cbc", "aes256-gcm@openssh.com", "arcfour128"],
							},
							{
								"@_key": "mac_algorithms",
								"elem": ["hmac-sha1", "hmac-sha2-256"],
							},
						],
					},
				],
			},
		]);

		expect(sshMeta?.scripts?.banner).toBe("SSH-2.0-OpenSSH_8.9p1");
		expect(sshMeta?.sshAuthMethods).toEqual(["publickey", "password"]);
		expect(sshMeta?.sshWeakAlgorithms).toEqual([
			"aes128-cbc",
			"arcfour128",
			"diffie-hellman-group1-sha1",
			"hmac-sha1",
		]);
		expect(sshMeta?.ftpAnonymousAllowed).toBeUndefined();
	});

	it("falls back to plain text script output parsing and detects anonymous FTP login", () => {
		const textFallback = parseNmapPortScripts([
			{
				"@_id": "ssh-auth-methods",
				"@_output": "Supported authentication methods:\n  keyboard-interactive\n  password",
			},
			{
				"@_id": "ssh2-enum-algos",
				"@_output": "kex_algorithms: (2)\n  diffie-hellman-group14-sha1\n  curve25519-sha256\nencryption_algorithms: (1)\n  3des-cbc",
			},
			{
				"@_id": "ftp-anon",
				"@_output": "Anonymous FTP login allowed (FTP code 230)",
			},
		]);

		expect(textFallback?.sshAuthMethods).toEqual(["keyboard-interactive", "password"]);
		expect(textFallback?.sshWeakAlgorithms).toEqual(["3des-cbc", "diffie-hellman-group14-sha1"]);
		expect(textFallback?.ftpAnonymousAllowed).toBe(true);

		const ftpDenied = parseNmapPortScripts([
			{
				"@_id": "ftp-anon",
				"@_output": "Anonymous FTP login not allowed",
			},
			{
				"@_id": "ssh2-enum-algos",
				"@_output": "kex_algorithms: (1)\n  curve25519-sha256",
			},
		]);
		expect(ftpDenied?.ftpAnonymousAllowed).toBeUndefined();
		expect(ftpDenied?.sshWeakAlgorithms).toBeUndefined();
	});

	it("promotes Nmap NSE service metadata into Confirmed VulnerabilityFindings", () => {
		const services: ServiceNode[] = [
			{ host: "192.168.56.114", port: 80, protocol: "tcp", service: "http", isHttp: true, scheme: "http", technologies: [] },
			{
				host: "192.168.56.114",
				port: 22,
				protocol: "tcp",
				service: "ssh",
				isHttp: false,
				technologies: ["openssh"],
				metadata: {
					sshAuthMethods: ["publickey", "password"],
					sshWeakAlgorithms: ["diffie-hellman-group1-sha1", "hmac-sha1"],
				},
			},
			{
				host: "::1",
				port: 21,
				protocol: "tcp",
				service: "ftp",
				isHttp: false,
				technologies: ["proftpd"],
				metadata: {
					ftpAnonymousAllowed: true,
				},
			},
		];

		const findings = extractServiceMetadataFindings(services);
		expect(findings).toHaveLength(3);
		expect(findings[0]?.title).toBe("Weak SSH Algorithms Supported");
		expect(findings[0]?.severity).toBe("medium");
		expect(findings[0]?.endpointUrl).toBe("192.168.56.114:22");
		expect(findings[0]?.source).toBe("nmap");
		expect(findings[1]?.title).toBe("SSH Password Authentication Enabled");
		expect(findings[1]?.severity).toBe("low");
		expect(findings[1]?.category).toBe("auth");
		expect(findings[2]?.title).toBe("Anonymous FTP Login Allowed");
		expect(findings[2]?.severity).toBe("high");
		expect(findings[2]?.endpointUrl).toBe("[::1]:21");
	});
});
