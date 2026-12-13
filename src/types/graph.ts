/** Supported HTTP methods tracked in the attack surface graph and verifier. */
export type HttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS";

/** Non-destructive NSE script audit metadata attached to a discovered `ServiceNode`. */
export interface ServiceScriptMetadata {
	/** Raw script outputs keyed by allowlisted NSE script id. */
	scripts?: Record<string, string>;
	/** Allowed SSH authentication methods reported by `ssh-auth-methods`. */
	sshAuthMethods?: string[];
	/** Weak or legacy SSH algorithms detected from `ssh2-enum-algos`. */
	sshWeakAlgorithms?: string[];
	/** Whether `ftp-anon` reported anonymous FTP login as permitted. */
	ftpAnonymousAllowed?: boolean;
}

/** Network service discovered during port and service enumeration. */
export interface ServiceNode {
	host: string;
	port: number;
	protocol: "tcp" | "udp";
	service: string;
	product?: string;
	version?: string;
	banner?: string;
	isHttp: boolean;
	scheme?: "http" | "https";
	technologies: string[];
	metadata?: ServiceScriptMetadata;
}

/** Deduplicated HTTP endpoint discovered by crawlers or manual input. */
export interface EndpointNode {
	id: string;
	url: string;
	method: HttpMethod;
	path: string;
	queryParams: string[];
	formFields: string[];
	headers: Record<string, string>;
	statusCode?: number;
	contentType?: string;
	/** Server banner header reported by `httpx` or HTTP probing (e.g., `Apache/2.4.18`). */
	server?: string;
	/** Normalized technology identifiers fingerprinted on this endpoint (e.g., `["wordpress", "php"]`). */
	technologies?: string[];
	/** Extracted HTML `<title>` text for LLM context enrichment. */
	pageTitle?: string;
	/** Extracted `<meta name="generator">` value (e.g., `WordPress 4.7.1`). */
	generator?: string;
	/** Compact plain-text preview of the page body for LLM reasoning. */
	bodySnippet?: string;
	authRequired: boolean;
	attackSurfaceScore: number;
	tags: string[];
	source: "nmap" | "ffuf" | "katana" | "manual";
}

/** Captured session headers and cookies reusable across chained exploit steps. */
export interface AuthContext {
	name: string;
	headers: Record<string, string>;
	cookies: Record<string, string>;
	sourceEndpoint?: string;
}

/** Normalized, deduplicated model of target services, endpoints, tech stacks, and auth contexts. */
export interface AttackSurfaceGraph {
	target: string;
	/** Build time as epoch milliseconds. */
	generatedAt: number;
	services: ServiceNode[];
	endpoints: EndpointNode[];
	technologies: string[];
	authContexts: AuthContext[];
}
