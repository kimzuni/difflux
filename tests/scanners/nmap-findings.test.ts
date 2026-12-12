import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	extractServiceMetadataFindings,
} from "@/scanners/index.ts";
import {
	type ServiceNode,
} from "@/types/index.ts";
import {
	VulnerabilityFindingSchema,
} from "@/utils/index.ts";



const SSH_ALGOS_OUTPUT = `\n  kex_algorithms: (2)\n      curve25519-sha256\n      diffie-hellman-group1-sha1\n  mac_algorithms: (1)\n      hmac-sha1\n${"      padding-algorithm\n".repeat(20)}`;

const SERVICES: ServiceNode[] = [
	{ host: "192.168.56.114", port: 80, protocol: "tcp", service: "http", isHttp: true, scheme: "http", technologies: [] },
	{
		host: "192.168.56.114",
		port: 22,
		protocol: "tcp",
		service: "ssh",
		isHttp: false,
		technologies: ["openssh"],
		metadata: {
			scripts: {
				"ssh2-enum-algos": SSH_ALGOS_OUTPUT,
				"ssh-auth-methods": "\n  Supported authentication methods: \n    publickey\n    password",
			},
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



describe("extractServiceMetadataFindings", () => {
	it("promotes Nmap NSE service metadata into Confirmed VulnerabilityFindings", () => {
		const findings = extractServiceMetadataFindings(SERVICES);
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
		for (const finding of findings) {
			expect(finding.evidence).toBeUndefined();
			expect(VulnerabilityFindingSchema.parse(JSON.parse(JSON.stringify(finding)))).toEqual(finding);
		}
	});

	it("attaches bounded NSE output, extracted values, criteria, and read-only re-check commands", () => {
		const [weak, password, ftp] = extractServiceMetadataFindings(SERVICES);

		expect(weak?.toolEvidence?.tool).toBe("nmap");
		expect(weak?.toolEvidence?.checks).toEqual(["ssh2-enum-algos"]);
		expect(weak?.toolEvidence?.output?.startsWith("kex_algorithms: (2)")).toBe(true);
		expect(weak?.toolEvidence?.output?.length).toBe(250);
		expect(weak?.toolEvidence?.extracted).toEqual(["diffie-hellman-group1-sha1", "hmac-sha1"]);
		expect(weak?.toolEvidence?.commands).toEqual(["nmap -Pn -p 22 --script ssh2-enum-algos 192.168.56.114"]);
		expect(weak?.toolEvidence?.verificationCriteria.pass[0]).toContain("diffie-hellman-group1-sha1, hmac-sha1");

		expect(password?.toolEvidence?.checks).toEqual(["ssh-auth-methods"]);
		expect(password?.toolEvidence?.output).toContain("password");
		expect(password?.toolEvidence?.commands).toEqual([
			"nmap -Pn -p 22 --script ssh-auth-methods 192.168.56.114",
			"ssh -vv -o BatchMode=yes -o PubkeyAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 22 difflux-probe@192.168.56.114",
		]);

		expect(ftp?.toolEvidence?.checks).toEqual(["ftp-anon"]);
		expect(ftp?.toolEvidence?.output).toBeUndefined();
		expect(ftp?.toolEvidence?.extracted).toBeUndefined();
		expect(ftp?.toolEvidence?.commands).toEqual(["nmap -6 -Pn -p 21 --script ftp-anon ::1"]);
		expect(ftp?.toolEvidence?.verificationCriteria.fail[0]).toContain("530");

		const commands = [weak, password, ftp].flatMap((finding) => finding?.toolEvidence?.commands ?? []).join("\n");
		expect(commands).not.toMatch(/brute|--script-args|passdb|userdb/);
	});
});
