import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	discoverAliveHosts,
	getLocalInterfaceIps,
	parseAliveHostsXml,
} from "@/scanners/index.ts";



const SAMPLE_DISCOVERY_XML = `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sn -oX - 192.168.56.0/24">
	<host>
		<status state="up" reason="arp-response"/>
		<address addr="192.168.56.1" addrtype="ipv4"/>
		<address addr="0A:00:27:00:00:00" addrtype="mac"/>
	</host>
	<host>
		<status state="up" reason="arp-response"/>
		<address addr="192.168.56.100" addrtype="ipv4"/>
	</host>
	<host>
		<status state="up" reason="arp-response"/>
		<address addr="192.168.56.114" addrtype="ipv4"/>
	</host>
	<host>
		<status state="up" reason="arp-response"/>
		<address addr="192.168.56.114" addrtype="ipv4"/>
	</host>
	<host>
		<status state="down" reason="no-response"/>
		<address addr="192.168.56.200" addrtype="ipv4"/>
	</host>
	<host>
		<status state="up" reason="nd-response"/>
		<address addr="fe80::1" addrtype="ipv6"/>
	</host>
	<host>
		<status state="up" reason="arp-response"/>
		<address addr="AA:BB:CC:DD:EE:FF" addrtype="mac"/>
	</host>
</nmaprun>`;



describe("Nmap CIDR alive host discovery", () => {
	it("collects local interface IPs from OS network interfaces", () => {
		const liveIps = getLocalInterfaceIps();
		expect(liveIps.size).toBeGreaterThanOrEqual(0);

		const customIps = getLocalInterfaceIps({
			lo: [
				{
					address: "127.0.0.1",
					netmask: "255.0.0.0",
					family: "IPv4",
					mac: "00:00:00:00:00:00",
					internal: true,
					cidr: "127.0.0.1/8",
				},
			],
			vboxnet0: [
				{
					address: "192.168.56.1",
					netmask: "255.255.255.0",
					family: "IPv4",
					mac: "0a:00:27:00:00:00",
					internal: false,
					cidr: "192.168.56.1/24",
				},
			],
			empty: undefined,
		});
		expect(customIps.has("127.0.0.1")).toBe(true);
		expect(customIps.has("192.168.56.1")).toBe(true);
	});

	it("parses alive hosts with status=up, skips down or MAC-only hosts, deduplicates, and excludes local IPs", () => {
		expect(parseAliveHostsXml("")).toEqual({ hosts: [], excludedLocalHosts: [] });

		const allUp = parseAliveHostsXml(SAMPLE_DISCOVERY_XML);
		expect(allUp.hosts).toEqual(["192.168.56.1", "192.168.56.100", "192.168.56.114", "fe80::1"]);
		expect(allUp.excludedLocalHosts).toEqual([]);

		const filtered = parseAliveHostsXml(SAMPLE_DISCOVERY_XML, new Set(["192.168.56.1", "fe80::1"]));
		expect(filtered.hosts).toEqual(["192.168.56.100", "192.168.56.114"]);
		expect(filtered.excludedLocalHosts).toEqual(["192.168.56.1", "fe80::1"]);
	});

	it("runs nmap -sn -oX - <cidr>, enforces /24-/32 prefix bounds, and degrades gracefully on errors", async () => {
		let capturedCmd: string[] = [];
		const okRes = await discoverAliveHosts("192.168.56.114/24", {
			timeoutMs: 10_000,
			localIps: new Set(["192.168.56.1"]),
			runCmd: (cmd) => {
				capturedCmd = cmd;
				return Promise.resolve({
					exitCode: 0,
					stdout: SAMPLE_DISCOVERY_XML,
					stderr: "",
					timedOut: false,
				});
			},
		});

		expect(capturedCmd).toEqual(["nmap", "-sn", "-oX", "-", "192.168.56.0/24"]);
		expect(okRes.cidr).toBe("192.168.56.0/24");
		expect(okRes.hosts).toEqual(["192.168.56.100", "192.168.56.114", "fe80::1"]);
		expect(okRes.excludedLocalHosts).toEqual(["192.168.56.1"]);
		expect(okRes.warnings).toEqual([]);

		let broadErr: unknown;
		try {
			await discoverAliveHosts("192.168.0.0/23", {
				runCmd: () => Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false }),
			});
		} catch (error) {
			broadErr = error;
		}
		expect(broadErr).toBeInstanceOf(Error);
		expect((broadErr as Error).message).toContain("too broad");

		const nonZero = await discoverAliveHosts("192.168.56.0/24", {
			runCmd: () => Promise.resolve({ exitCode: 1, stdout: "", stderr: "permission denied", timedOut: false }),
		});
		expect(nonZero.hosts).toEqual([]);
		expect(nonZero.warnings[0]).toContain("exited with code 1");

		const spawnErr = await discoverAliveHosts("192.168.56.0/24", {
			runCmd: () => Promise.reject(new Error("spawn ENOENT")),
		});
		expect(spawnErr.hosts).toEqual([]);
		expect(spawnErr.warnings[0]).toContain("spawn ENOENT");
	});
});
