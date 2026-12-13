import {
	XMLParser,
} from "fast-xml-parser";

import {
	type ServiceNode,
} from "@/types/index.ts";
import {
	evaluateSubprocessResult,
	getErrorMessage,
	runSubprocess,
	type SubprocessRunner,
} from "@/utils/index.ts";

import {
	parseNmapPortScripts,
	type RawNmapScript,
	resolveSafeNmapScripts,
} from "./nmap-scripts.ts";



/** Options controlling `runNmapScan` execution and test mocking. */
export interface NmapScanOptions {
	/** Subprocess timeout in milliseconds; omit to run without a timeout. */
	timeoutMs?: number;
	/** Optional port specification passed to nmap `-p` (e.g., `"80,443,8080"` or `"-"`). */
	ports?: string;
	/** Number of top ports passed to nmap `--top-ports` when `ports` is unset (default: `1000`). */
	topPorts?: number;
	/** Allowlisted non-destructive NSE scripts passed to `--script` (defaults to `SAFE_NMAP_SCRIPTS`; pass `[]` to omit). */
	scripts?: readonly string[];
	/** Optional subprocess runner override for unit testing. */
	runCmd?: SubprocessRunner;
}

/** Structured result returned by `runNmapScan` without throwing on partial scanner failures. */
export interface NmapScanResult {
	services: ServiceNode[];
	warnings: string[];
}

interface RawNmapXml {
	nmaprun?: {
		host?: RawNmapHost[];
	};
}

interface RawNmapHost {
	address?: { "@_addr"?: string; "@_addrtype"?: string }[];
	hostnames?: {
		hostname?: { "@_name"?: string; "@_type"?: string }[];
	};
	ports?: {
		port?: RawNmapPort[];
	};
}

interface RawNmapPort {
	"@_protocol"?: string;
	"@_portid"?: string;
	"state"?: { "@_state"?: string };
	"service"?: {
		"@_name"?: string;
		"@_product"?: string;
		"@_version"?: string;
		"@_extrainfo"?: string;
		"@_tunnel"?: string;
		"cpe"?: string[];
	};
	"script"?: RawNmapScript[];
}



const ARRAY_TAGS = new Set(["host", "address", "hostname", "port", "cpe", "script", "table", "elem"]);

const nmapXmlParser = new XMLParser({
	ignoreAttributes: false,
	attributeNamePrefix: "@_",
	htmlEntities: true,
	isArray: (tagName) => ARRAY_TAGS.has(tagName),
});

function detectHttpInfo(serviceName: string, tunnel?: string): { isHttp: boolean; scheme?: "http" | "https" } {
	const name = serviceName.toLowerCase();
	const isSsl = tunnel?.toLowerCase() === "ssl" || name.includes("https") || name.includes("ssl/http");
	if (isSsl) {
		return { isHttp: true, scheme: "https" };
	}
	if (name === "http" || name.startsWith("http-") || name.includes("http")) {
		return { isHttp: true, scheme: "http" };
	}
	return { isHttp: false };
}

function extractTechnologies(product?: string, cpes?: string[]): string[] {
	const techs = new Set<string>();
	if (product?.trim()) {
		techs.add(product.trim().toLowerCase());
	}
	for (const cpe of cpes ?? []) {
		const parts = cpe.split(":");
		const productPart = parts[3]?.trim().toLowerCase();
		if (productPart && productPart !== "*") {
			techs.add(productPart);
		}
	}
	return [...techs];
}

function resolveHostIdentifier(host: RawNmapHost, fallbackHost: string): string {
	const userHostname = host.hostnames?.hostname?.find((h) => h["@_type"] === "user")?.["@_name"]?.trim();
	if (userHostname) return userHostname;
	const ipAddr = host.address?.find((a) => a["@_addrtype"] === "ipv4" || a["@_addrtype"] === "ipv6")?.["@_addr"];
	return ipAddr?.trim() ?? fallbackHost;
}

/** Parses `nmap -oX -` XML output into deduplicated open `ServiceNode` entries. */
export function parseNmapXml(xml: string, fallbackHost = "unknown"): ServiceNode[] {
	if (!xml.trim()) {
		return [];
	}

	const parsed = nmapXmlParser.parse(xml) as RawNmapXml;
	const hosts = parsed.nmaprun?.host ?? [];
	const services: ServiceNode[] = [];

	for (const host of hosts) {
		const hostId = resolveHostIdentifier(host, fallbackHost);
		for (const portEntry of host.ports?.port ?? []) {
			if (portEntry.state?.["@_state"] !== "open") {
				continue;
			}
			const portNum = Number.parseInt(portEntry["@_portid"] ?? "", 10);
			if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
				continue;
			}

			const protocol = portEntry["@_protocol"] === "udp" ? "udp" : "tcp";
			const svc = portEntry.service;
			const serviceName = svc?.["@_name"]?.trim() ?? "unknown";
			const product = svc?.["@_product"]?.trim();
			const version = svc?.["@_version"]?.trim();
			const extraInfo = svc?.["@_extrainfo"]?.trim();
			const bannerParts = [product, version, extraInfo].filter((p): p is string => Boolean(p));
			const { isHttp, scheme } = detectHttpInfo(serviceName, svc?.["@_tunnel"]);
			const metadata = parseNmapPortScripts(portEntry.script);
			const banner = bannerParts.length > 0 ? bannerParts.join(" ") : metadata?.scripts?.banner;

			services.push({
				host: hostId,
				port: portNum,
				protocol,
				service: serviceName,
				product,
				version,
				banner,
				isHttp,
				scheme,
				technologies: extractTechnologies(product, svc?.cpe),
				...(metadata ? { metadata } : {}),
			});
		}
	}

	return services;
}

/**
 * Runs `nmap -sV -Pn --open -oX -` with allowlisted non-destructive NSE scripts against `targetHost`.
 * @throws {Error} If `options.scripts` contains any script outside `SAFE_NMAP_SCRIPTS`.
 */
export async function runNmapScan(
	targetHost: string,
	options: NmapScanOptions = {},
): Promise<NmapScanResult> {
	const timeoutMs = options.timeoutMs;
	const runCmd = options.runCmd ?? runSubprocess;
	const safeScripts = resolveSafeNmapScripts(options.scripts);
	const args = ["nmap", "-sV", "-Pn", "--open", "-oX", "-"];
	if (safeScripts.length > 0) {
		args.push("--script", safeScripts.join(","));
	}
	if (options.ports?.trim()) {
		args.push("-p", options.ports.trim());
	} else {
		args.push("--top-ports", String(options.topPorts ?? 1_000));
	}
	args.push(targetHost);

	try {
		const res = await runCmd(args, timeoutMs);
		const { warnings, hasUsableOutput } = evaluateSubprocessResult("nmap", targetHost, res, timeoutMs);
		if (!hasUsableOutput) {
			return { services: [], warnings };
		}
		const services = parseNmapXml(res.stdout, targetHost);
		return { services, warnings };
	} catch (error) {
		return { services: [], warnings: [`nmap execution failed: ${getErrorMessage(error)}`] };
	}
}
