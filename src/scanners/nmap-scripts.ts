import {
	type ServiceNode,
	type ServiceScriptMetadata,
	type VulnerabilityFinding,
} from "@/types/index.ts";



/** Strictly allowlisted, non-destructive Nmap NSE scripts permitted for service inspection. */
export const SAFE_NMAP_SCRIPTS = [
	"banner",
	"ssh2-enum-algos",
	"ssh-auth-methods",
	"ftp-anon",
] as const;

const SAFE_NMAP_SCRIPT_SET = new Set<string>(SAFE_NMAP_SCRIPTS);
const WEAK_SSH_ALGO_PATTERN = /(?:^|-)(?:md5|sha1|des|3des|cbc|none)(?:$|[-@])|arcfour|diffie-hellman-group1-sha1|umac-64/i;



/** Union of allowlisted non-destructive Nmap NSE script identifiers. */
export type SafeNmapScript = (typeof SAFE_NMAP_SCRIPTS)[number];

/** Raw `<table ...>` element decoded from `nmap -oX -` XML output. */
export interface RawNmapScriptTable {
	"@_key"?: string;
	"elem"?: (string | { "#text"?: string })[];
	"table"?: RawNmapScriptTable[];
}

/** Raw `<script ...>` element decoded from `nmap -oX -` XML output. */
export interface RawNmapScript {
	"@_id"?: string;
	"@_output"?: string;
	"elem"?: (string | { "#text"?: string })[];
	"table"?: RawNmapScriptTable[];
}



/**
 * Validates and deduplicates requested Nmap NSE scripts against `SAFE_NMAP_SCRIPTS`.
 * Strictly rejects `brute` or any non-allowlisted script names to enforce non-destructive boundaries.
 * @throws {Error} If any requested script is outside the allowlist.
 */
export function resolveSafeNmapScripts(requested?: readonly string[]): SafeNmapScript[] {
	if (requested === undefined) {
		return [...SAFE_NMAP_SCRIPTS];
	}

	const allowed: SafeNmapScript[] = [];
	const seen = new Set<string>();
	const disallowed: string[] = [];

	for (const raw of requested) {
		const normalized = raw.trim().toLowerCase();
		if (!normalized) continue;
		if (!SAFE_NMAP_SCRIPT_SET.has(normalized)) {
			disallowed.push(raw.trim());
			continue;
		}
		if (!seen.has(normalized)) {
			seen.add(normalized);
			allowed.push(normalized as SafeNmapScript);
		}
	}

	if (disallowed.length > 0) {
		throw new Error(
			`Disallowed Nmap NSE script(s): ${disallowed.join(", ")} (only allowlisted non-destructive scripts are permitted; brute/exploit categories are strictly blocked)`,
		);
	}

	return allowed;
}

function extractElemValues(elems?: (string | { "#text"?: string })[]): string[] {
	const values: string[] = [];
	for (const elem of elems ?? []) {
		const text = typeof elem === "string" ? elem.trim() : elem["#text"]?.trim();
		if (text) {
			values.push(text);
		}
	}
	return values;
}

function collectScriptElements(script: RawNmapScript): string[] {
	const values = extractElemValues(script.elem);
	const walk = (tables?: RawNmapScriptTable[]): void => {
		for (const tbl of tables ?? []) {
			values.push(...extractElemValues(tbl.elem));
			walk(tbl.table);
		}
	};
	walk(script.table);
	return values;
}

function parseIndentedOutputLines(output: string): string[] {
	return output
		.split(/\r?\n/)
		.map((line) => line.trim())
		.filter((line) => line.length > 0 && !line.endsWith(":") && !/\(\d+\)$/.test(line));
}

function extractSshAuthMethods(script: RawNmapScript, output: string): string[] {
	const rawItems = collectScriptElements(script);
	const candidates = rawItems.length > 0 ? rawItems : parseIndentedOutputLines(output);
	return [...new Set(candidates.map((m) => m.toLowerCase()))];
}

function extractWeakSshAlgorithms(script: RawNmapScript, output: string): string[] {
	const rawItems = collectScriptElements(script);
	const candidates = rawItems.length > 0 ? rawItems : parseIndentedOutputLines(output);
	return [...new Set(candidates.filter((algo) => WEAK_SSH_ALGO_PATTERN.test(algo)))].sort();
}

/**
 * Parses Nmap `<script>` entries on a port into structured `ServiceScriptMetadata`.
 * Returns `undefined` when no usable script output is present.
 */
export function parseNmapPortScripts(scripts?: RawNmapScript[]): ServiceScriptMetadata | undefined {
	if (!scripts || scripts.length === 0) {
		return undefined;
	}

	const scriptMap: Record<string, string> = {};
	let sshAuthMethods: string[] | undefined;
	let sshWeakAlgorithms: string[] | undefined;
	let ftpAnonymousAllowed: boolean | undefined;

	for (const script of scripts) {
		const id = script["@_id"]?.trim().toLowerCase();
		const output = script["@_output"]?.trim() ?? "";
		if (!id || !output) {
			continue;
		}
		scriptMap[id] = output;

		if (id === "ssh-auth-methods") {
			const methods = extractSshAuthMethods(script, output);
			if (methods.length > 0) {
				sshAuthMethods = methods;
			}
		} else if (id === "ssh2-enum-algos") {
			const weak = extractWeakSshAlgorithms(script, output);
			if (weak.length > 0) {
				sshWeakAlgorithms = weak;
			}
		} else if (id === "ftp-anon") {
			if (/anonymous ftp login allowed/i.test(output)) {
				ftpAnonymousAllowed = true;
			}
		}
	}

	if (Object.keys(scriptMap).length === 0) {
		return undefined;
	}

	return {
		scripts: scriptMap,
		...(sshAuthMethods ? { sshAuthMethods } : {}),
		...(sshWeakAlgorithms ? { sshWeakAlgorithms } : {}),
		...(ftpAnonymousAllowed !== undefined ? { ftpAnonymousAllowed } : {}),
	};
}

function formatServiceEndpoint(host: string, port: number): string {
	return host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`;
}

/** Converts non-destructive Nmap NSE script findings (`ServiceNode.metadata`) into `VulnerabilityFinding` entries. */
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
				detectedAt,
			});
		}
	}

	return findings;
}
