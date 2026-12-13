import {
	type NetworkInterfaceInfo,
	networkInterfaces,
} from "node:os";

import {
	XMLParser,
} from "fast-xml-parser";

import {
	evaluateSubprocessResult,
	getErrorMessage,
	runSubprocess,
	type SubprocessRunner,
} from "@/utils/index.ts";
import {
	assertValidScanCidr,
} from "@/verifier/index.ts";



const DISCOVERY_ARRAY_TAGS = new Set(["host", "address"]);

const discoveryXmlParser = new XMLParser({
	ignoreAttributes: false,
	attributeNamePrefix: "@_",
	isArray: (tagName) => DISCOVERY_ARRAY_TAGS.has(tagName),
});



/** Options controlling `discoverAliveHosts` execution and test mocking. */
export interface HostDiscoveryOptions {
	/** Subprocess timeout in milliseconds; omit to run without a timeout. */
	timeoutMs?: number;
	/** Optional set of local interface IPs to exclude from discovered hosts (defaults to `getLocalInterfaceIps()`). */
	localIps?: ReadonlySet<string>;
	/** Optional subprocess runner override for unit testing. */
	runCmd?: SubprocessRunner;
}

/** Structured result returned by `discoverAliveHosts` for a validated IPv4 CIDR subnet. */
export interface HostDiscoveryResult {
	cidr: string;
	hosts: string[];
	excludedLocalHosts: string[];
	warnings: string[];
}

interface RawDiscoveryHost {
	status?: { "@_state"?: string };
	address?: { "@_addr"?: string; "@_addrtype"?: string }[];
}

interface RawDiscoveryXml {
	nmaprun?: {
		host?: RawDiscoveryHost[];
	};
}



/** Collects normalized IP addresses assigned to local host network interfaces. */
export function getLocalInterfaceIps(
	interfaces: NodeJS.Dict<NetworkInterfaceInfo[]> = networkInterfaces(),
): Set<string> {
	const ips = new Set<string>();
	for (const entries of Object.values(interfaces)) {
		for (const entry of entries ?? []) {
			const addr = entry.address.trim().toLowerCase();
			if (addr) {
				ips.add(addr);
			}
		}
	}
	return ips;
}

/** Parses `nmap -sn -oX -` XML output into deduplicated alive host IPs, filtering out `localIps`. */
export function parseAliveHostsXml(
	xml: string,
	localIps: ReadonlySet<string> = new Set(),
): { hosts: string[]; excludedLocalHosts: string[] } {
	if (!xml.trim()) {
		return { hosts: [], excludedLocalHosts: [] };
	}

	const parsed = discoveryXmlParser.parse(xml) as RawDiscoveryXml;
	const hosts = new Set<string>();
	const excluded = new Set<string>();

	for (const entry of parsed.nmaprun?.host ?? []) {
		if (entry.status?.["@_state"] !== "up") {
			continue;
		}
		const ip = entry.address?.find((a) => a["@_addrtype"] === "ipv4")?.["@_addr"]?.trim()
			?? entry.address?.find((a) => a["@_addrtype"] === "ipv6")?.["@_addr"]?.trim();
		if (!ip) {
			continue;
		}
		if (localIps.has(ip.toLowerCase())) {
			excluded.add(ip);
			continue;
		}
		hosts.add(ip);
	}

	return {
		hosts: [...hosts],
		excludedLocalHosts: [...excluded],
	};
}

/**
 * Runs `nmap -sn -oX - <cidr>` to enumerate alive hosts within a validated `/24`–`/32` IPv4 CIDR,
 * excluding local host interface IP addresses.
 * @throws {Error} If `cidr` is malformed or broader than `/24`.
 */
export async function discoverAliveHosts(
	cidr: string,
	options: HostDiscoveryOptions = {},
): Promise<HostDiscoveryResult> {
	const validated = assertValidScanCidr(cidr);
	const timeoutMs = options.timeoutMs;
	const runCmd = options.runCmd ?? runSubprocess;
	const localIps = options.localIps ?? getLocalInterfaceIps();
	const args = ["nmap", "-sn", "-oX", "-", validated.cidr];

	try {
		const res = await runCmd(args, timeoutMs);
		const { warnings, hasUsableOutput } = evaluateSubprocessResult("nmap -sn", validated.cidr, res, timeoutMs);
		if (!hasUsableOutput) {
			return { cidr: validated.cidr, hosts: [], excludedLocalHosts: [], warnings };
		}
		const { hosts, excludedLocalHosts } = parseAliveHostsXml(res.stdout, localIps);
		return { cidr: validated.cidr, hosts, excludedLocalHosts, warnings };
	} catch (error) {
		return {
			cidr: validated.cidr,
			hosts: [],
			excludedLocalHosts: [],
			warnings: [`nmap host discovery failed: ${getErrorMessage(error)}`],
		};
	}
}
