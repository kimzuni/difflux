import {
	type ServiceNode,
	type ToolEvidence,
	type VerificationCriteria,
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	shellArg,
	toEvidenceSnippet,
} from "@/utils/index.ts";

import {
	type SafeNmapScript,
} from "./nmap-scripts.ts";



/** Placeholder login used by read-only SSH auth-method checks; no credentials are ever sent. */
const SSH_PROBE_USER = "difflux-probe";



function formatServiceEndpoint(host: string, port: number): string {
	return host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`;
}

function buildNmapScriptCommand(service: ServiceNode, script: SafeNmapScript): string {
	const ipv6 = service.host.includes(":") ? ["-6"] : [];
	return ["nmap", ...ipv6, "-Pn", "-p", String(service.port), "--script", script, shellArg(service.host)].join(" ");
}

function buildSshAuthCommand(service: ServiceNode): string {
	return [
		"ssh",
		"-vv",
		"-o BatchMode=yes",
		"-o PubkeyAuthentication=no",
		"-o StrictHostKeyChecking=no",
		"-o UserKnownHostsFile=/dev/null",
		"-p",
		String(service.port),
		shellArg(`${SSH_PROBE_USER}@${service.host}`),
	].join(" ");
}

function buildScriptEvidence(
	service: ServiceNode,
	script: SafeNmapScript,
	extracted: string[] | undefined,
	criteria: VerificationCriteria,
	extraCommands: string[] = [],
): ToolEvidence {
	const output = toEvidenceSnippet(service.metadata?.scripts?.[script]);
	return {
		tool: "nmap",
		checks: [script],
		...(output ? { output } : {}),
		...(extracted?.length ? { extracted } : {}),
		commands: [buildNmapScriptCommand(service, script), ...extraCommands],
		verificationCriteria: criteria,
	};
}

/** Converts allowlisted Nmap NSE metadata into findings carrying script output and read-only re-check commands. */
export function extractServiceMetadataFindings(services: ServiceNode[]): VulnerabilityFinding[] {
	const findings: VulnerabilityFinding[] = [];
	const detectedAt = new Date().toISOString();

	for (const service of services) {
		const meta = service.metadata;
		if (!meta) continue;
		const endpointUrl = formatServiceEndpoint(service.host, service.port);

		if (meta.sshWeakAlgorithms && meta.sshWeakAlgorithms.length > 0) {
			findings.push({
				id: `nmap:ssh-weak-algos:${endpointUrl}`,
				title: "Weak SSH Algorithms Supported",
				severity: "medium",
				status: "Confirmed",
				category: "misconfig",
				endpointUrl,
				description: `SSH service advertises deprecated or weak algorithms: ${meta.sshWeakAlgorithms.join(", ")}.`,
				remediation: "Disable legacy CBC, SHA-1, MD5, arcfour, and 1024-bit DH algorithms in sshd_config.",
				source: "nmap",
				toolEvidence: buildScriptEvidence(service, "ssh2-enum-algos", meta.sshWeakAlgorithms, {
					pass: [`ssh2-enum-algos still lists at least one of: ${meta.sshWeakAlgorithms.join(", ")}`],
					fail: ["Only modern algorithms are listed (no CBC, SHA-1, MD5, arcfour, umac-64, or group1 key exchange)"],
				}),
				detectedAt,
			});
		}

		if (meta.sshAuthMethods?.some((m) => m === "password" || m === "keyboard-interactive")) {
			findings.push({
				id: `nmap:ssh-password-auth:${endpointUrl}`,
				title: "SSH Password Authentication Enabled",
				severity: "low",
				status: "Confirmed",
				category: "auth",
				endpointUrl,
				description: `SSH service permits password-based authentication (methods: ${meta.sshAuthMethods.join(", ")}).`,
				remediation: "Set PasswordAuthentication no in sshd_config and enforce SSH key-based authentication.",
				source: "nmap",
				toolEvidence: buildScriptEvidence(service, "ssh-auth-methods", meta.sshAuthMethods, {
					pass: ["ssh-auth-methods, or the ssh -vv line 'Authentications that can continue:', lists password or keyboard-interactive"],
					fail: ["Only publickey (or no method) is offered for unauthenticated users"],
				}, [buildSshAuthCommand(service)]),
				detectedAt,
			});
		}

		if (meta.ftpAnonymousAllowed) {
			findings.push({
				id: `nmap:ftp-anon:${endpointUrl}`,
				title: "Anonymous FTP Login Allowed",
				severity: "high",
				status: "Confirmed",
				category: "auth",
				endpointUrl,
				description: "FTP service permits unauthenticated anonymous login (confirmed by Nmap ftp-anon).",
				remediation: "Disable anonymous FTP login in server configuration and migrate to authenticated SFTP/FTPS.",
				source: "nmap",
				toolEvidence: buildScriptEvidence(service, "ftp-anon", undefined, {
					pass: ["ftp-anon output reports 'Anonymous FTP login allowed (FTP code 230)'"],
					fail: ["ftp-anon prints no output or the server rejects anonymous login (FTP code 530)"],
				}),
				detectedAt,
			});
		}
	}

	return findings;
}
