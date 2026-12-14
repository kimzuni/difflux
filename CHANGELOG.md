# [0.2.0](https://github.com/kimzuni/difflux/compare/v0.1.0...v0.2.0) (2026-12-14)


* feat(cli)!: add update subcommand and remove custom --template flag ([456953a](https://github.com/kimzuni/difflux/commit/456953a8bd1eb1071b8354d4a8c6d499b8af1a37))
* feat(cli)!: remove default scanner timeout and rename --timeout to --http-timeout ([5ab4343](https://github.com/kimzuni/difflux/commit/5ab43439e48a6cbff8504bac4e873d2641398336))


### Bug Fixes

* disable fetch idle timeout so custom timeout applies ([e0c8d71](https://github.com/kimzuni/difflux/commit/e0c8d712381694d8af04a3cb704a22a7d89450ae))
* **scan:** remove restrictive nuclei timeout, retries, and concurrency flags ([3e3bb2e](https://github.com/kimzuni/difflux/commit/3e3bb2ea4b34026b66734c6d3ff2d8930e28a447))


### Features

* **cli:** add --no-probe-policy flag to bypass target IP range checks ([e7bf5f0](https://github.com/kimzuni/difflux/commit/e7bf5f0d26d8bb0b2261f134cdc3e08de4b45d2f))
* **cli:** add non-blocking update check with quiet and env opt-out ([48972d6](https://github.com/kimzuni/difflux/commit/48972d677546f976132de1e9ba86ab8520d0120b))
* **cli:** add short flags for common CLI options ([3ccf404](https://github.com/kimzuni/difflux/commit/3ccf404722cfbda2db5a1b3ed29fa12f177b2c74))
* **reporter:** show local time + unix timestamp and store report times as epoch ms ([290ccb2](https://github.com/kimzuni/difflux/commit/290ccb2dd89bd7121837978515d991493a4bcd19))
* **report:** record CVE/CWE classification and references from nuclei findings ([372747e](https://github.com/kimzuni/difflux/commit/372747ed3d41e13f5da9db392a0874cf81579911))
* **report:** show Request Body row in comparison table when present ([52fc402](https://github.com/kimzuni/difflux/commit/52fc4022e7f8de655f18b7daa7e1a5c7289665c3))
* **scan:** add --ping-only option for host discovery only ([dcdb1ea](https://github.com/kimzuni/difflux/commit/dcdb1ea4b2cbaa12de4d87010c668577de2836ef))
* **scan:** enable default-login nuclei templates under --no-probe-policy ([09c49b7](https://github.com/kimzuni/difflux/commit/09c49b77c3a0a1e96b39980900b88cacb15f6176))


### BREAKING CHANGES

* The `--template` flag has been removed; use `difflux update` to manage nuclei templates.
* Scanner subprocesses no longer enforce a default timeout when omitted, and `--timeout` has been renamed to `--http-timeout`.

# [0.1.0](https://github.com/kimzuni/difflux/compare/v0.0.0...v0.1.0) (2026-12-12)


### Bug Fixes

* display skip step with dim on verbose ([7e805a9](https://github.com/kimzuni/difflux/commit/7e805a95e2a024afe24ed0b612ba27ee9251ab67))
* display skipped step with use cache ([496ab98](https://github.com/kimzuni/difflux/commit/496ab98951491fcff1cb6295c57fce8809a4894f))
* ffuf/katana/nuclei scan logic and llm prompt ([bd7f14e](https://github.com/kimzuni/difflux/commit/bd7f14edddf2f4e3fcb5b8ba2047cb4e8202022f))
* finding tree to per-ip in cli output ([175dbed](https://github.com/kimzuni/difflux/commit/175dbed6ea6bd7071cf2d9872c5e9d8b718936fe))
* missing ip/port/result in cli output ([8ea5f36](https://github.com/kimzuni/difflux/commit/8ea5f36e85a58d6a192b0b2711a05f2d1c72d169))
* warning with nuclei no templates error ([b66b103](https://github.com/kimzuni/difflux/commit/b66b103867c3c82b8b1ced62dc166fc21c41a123))


### Features

* add Docker support with Dockerfile and docker-compose.yml, and update documentation ([e99491f](https://github.com/kimzuni/difflux/commit/e99491fe94de6c499ee2536e3a55acdb88b0667b))
* add fuzz with ffuf and update llm/options ([1c6f5d6](https://github.com/kimzuni/difflux/commit/1c6f5d6df651f982c2ce353502cd341ffeb7a29f))
* add nmap port scanning options and update CLI configuration ([f6f03b2](https://github.com/kimzuni/difflux/commit/f6f03b2238c858552924919e47b124361ccb39dd))
* add support for listing available models from LLM endpoint and enhance related tests ([8f4db3a](https://github.com/kimzuni/difflux/commit/8f4db3a790c6ce858f0e10128e82dcb88e86c3c4))
* **cli:** enforce per-subcommand flag validation and dedicated help output ([4cb3d47](https://github.com/kimzuni/difflux/commit/4cb3d47286adb5eb3c8775fd7f3a8365c5f4a3bb))
* **cli:** persist attack surface graph and support recon reuse flags ([6250892](https://github.com/kimzuni/difflux/commit/6250892bb3930890cb65367d2b4ca7a5b8745131))
* implement AI verification planner, multi-step chainer, and Nuclei YAML compiler ([5bcd4ec](https://github.com/kimzuni/difflux/commit/5bcd4ec063534c31ca4323fe054d6d87bacc9da0))
* implement domain types, runtime validation, and doctor CLI command ([f5aa2e4](https://github.com/kimzuni/difflux/commit/f5aa2e404f2012b75395380e7580fcf3ab5625e9))
* implement FSM scan orchestrator, Markdown/JSON reporter, and CLI integration ([50f08cd](https://github.com/kimzuni/difflux/commit/50f08cd3ba64a37f7ae7d302639a852aa4e8345c))
* implement nuclei scanner, differential HTTP verifier, and heuristic probe framework ([072da2d](https://github.com/kimzuni/difflux/commit/072da2debec1af086c7c71747847d88aa982afc2))
* implement scope guardrails, scanner wrappers, and attack surface graph builder ([68eaa60](https://github.com/kimzuni/difflux/commit/68eaa60577ba10f687f2ce72d7896c8bb394a6f1))
* refine heuristic confirmation thresholds and integrate nuclei DAST ([11b6374](https://github.com/kimzuni/difflux/commit/11b63745c6eaf8dfa851e6e360dc429bff760f8e))
* **report:** separate differential verified findings from scanner matches ([8a103ce](https://github.com/kimzuni/difflux/commit/8a103ce0407b1f2020c4c1e0964b10f569293850))
* **scanners:** promote Nmap NSE service metadata to vulnerability findings ([8708436](https://github.com/kimzuni/difflux/commit/8708436c06676657814ff54f2b6896036d7f6791))
* show only valid paths by default with --show-all flag ([2109f3e](https://github.com/kimzuni/difflux/commit/2109f3ebcc488562df719d300fa5689d0a170dd2))
* support `ip` or `ip:port` in scan target option ([694b222](https://github.com/kimzuni/difflux/commit/694b222e73564f514377d660c14f3c46a199e682))
* support cidr only 24 to 32 ([c2bc90e](https://github.com/kimzuni/difflux/commit/c2bc90e2f13f46289f30c1b689f2a4272c4c9d19))
* support debug option ([8bd3043](https://github.com/kimzuni/difflux/commit/8bd30439c7fd3155601defa2ab75ad204f9fa37c))
* support multi-target scanning and enable cache by default ([8b0088d](https://github.com/kimzuni/difflux/commit/8b0088d6431602ae3cd62e2aef4dc6885593a87f))
* support non-http(ssh/network) ([ae44626](https://github.com/kimzuni/difflux/commit/ae44626445dddb15d87498879ade72e45f56a0f1))
* support report history and sub command ([64fc805](https://github.com/kimzuni/difflux/commit/64fc80524a23e96fd49cbc71a2df5f4d08077480))
* update output handling and options ([0ca576e](https://github.com/kimzuni/difflux/commit/0ca576efc56cffdb7855b260de7bac8f5d470aad))
* **verifier:** enforce non-destructive policy gate and add PoC report evidence ([ef350e2](https://github.com/kimzuni/difflux/commit/ef350e21b9c32f5b14389efb92f8ac26c7c33104))
* **verifier:** populate default diagnostic probe templates and mock server tests ([a27889a](https://github.com/kimzuni/difflux/commit/a27889a078c1fef59d402383cb37449c3dcd1aa1))
* **verify:** add non-destructive proof evidence and reproducible reporting ([716e63a](https://github.com/kimzuni/difflux/commit/716e63abc5181d253a2b54149568149315c39afe))


### Performance Improvements

* scan with httpx ([752815c](https://github.com/kimzuni/difflux/commit/752815ce95ba0709fb4cf1a45c0150f876dd9860))
* **scanners:** target Nuclei network scans per discovered service with -nh ([f2c17a3](https://github.com/kimzuni/difflux/commit/f2c17a33169e3576cbef239a17b39e5345c63620))
