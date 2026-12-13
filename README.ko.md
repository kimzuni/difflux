# difflux

[English](./README.md) | **한국어**

실제 HTTP Baseline 응답과 차분(Differential)을 비교해 오탐을 걸러내고, 확정된 취약점을 재사용 가능한
[Nuclei](https://github.com/projectdiscovery/nuclei) v3 YAML 템플릿으로 컴파일하는 블랙박스 웹 보안 진단 CLI입니다.

`difflux`는 `nmap`, `ffuf`, `katana`, `httpx`, `nuclei` 결과를 하나의 공격 표면 그래프로 정리한 뒤, 정상 응답과
실제 프로브 응답의 차이를 확인해 확정된 건만 리포트와 Nuclei YAML 템플릿으로 남깁니다.

> [!CAUTION]
> 본인이 소유하거나 서면으로 사전 허가를 받은 대상에만 `difflux`를 실행하세요.

## 빠른 시작

```bash
bun install
bun run dev doctor
bun run dev scan --target example.com --no-ai
```

단일 번들로 빌드해서 실행할 수도 있습니다.

```bash
bun run build
bun dist/index.js scan --target example.com --no-ai
```

## 동작 방식

```mermaid
flowchart TD
	target(["스캔 대상<br/>URL · host:port · CIDR /24–/32"])

	subgraph recon ["1 · 정찰"]
		direction LR
		nmap["nmap<br/>활성 호스트(CIDR) · 포트 스캔"] --> ffuf["ffuf<br/>경로 탐색"] --> katana["katana<br/>링크 · 폼 · JS"]
	end

	asg[("2 · 공격 표면 그래프<br/>중복 제거 엔드포인트 · 파라미터 · 기술 스택")]
	scan["3 · 스캔<br/>nuclei: 기술 태그 · network/ssl · DAST"]

	subgraph verify ["4 · 검증"]
		direction LR
		heur["휴리스틱 프로브"] --> diff{"기준 응답 vs 프로브<br/>비교"}
		llm["LLM 플래너<br/>(선택 옵션)"] -.-> diff
	end

	compile["5 · 컴파일<br/>확정 → Nuclei YAML"]
	report["6 · 리포트<br/>report.md · report.json"]
	dropped["오탐<br/>제외"]
	recheck["0 · verify<br/>패치 후 재확인"]

	target --> recon --> asg --> scan --> verify
	diff -- "확정 (Confirmed)" --> compile --> report
	diff -- "의심 (Suspected)" --> report
	diff -.-> dropped
	compile -.-> recheck
```

1. **정찰 및 그래프 구성**: `nmap`(허용된 비파괴적 NSE 스크립트 및 `/24`–`/32` CIDR 호스트 탐색) 결과에 `ffuf`
   숨은 경로 탐색과 `katana` 크롤링을 연계해 중복·정적 파일을 제거하고, `httpx -tech-detect` 기술 스택
   핑거프린팅(미설치 시 자동 폴백)과 HTML 페이지 컨텍스트(`<title>`, `generator`, 폼)를 병합해 `graph.json`으로
   저장합니다.
2. **하이브리드 스캔 및 차분 HTTP 검증**: 기술 스택 기반 `nuclei (-tags)`, 비-HTTP `network/`·`ssl/` 스캔, 파라미터
   엔드포인트 대상 `nuclei -dast`를 차분 HTTP 검증기와 병행합니다. 비인코딩 HTML 특수문자 반사, 접두사 기반 SSTI,
   명시적 오류 지표, 응답 지연이 확인된 경우에만 보수적으로 `Confirmed`로 승격하며, 이스케이프/영숫자 반사나 오류
   지표 없는 단순 `500` 전이는 `Suspected`로 분류합니다.
3. **Nuclei YAML 컴파일**: 확정된 단일 요청이나 다단계 토큰·쿠키 체인을 `templates/difflux-*.yaml`로 저장하고,
   `nuclei -validate -duc`로 문법까지 확인합니다.
4. **코드 레벨 가드레일**: 모든 아웃바운드 요청과 리다이렉트는 `assertInScope`(호스트, 서브도메인, `/24`–`/32`
   CIDR, 포트, IP 우회 차단), `assertNonDestructivePayload`, HTTP 전용 LLM 경계, 동시성 제한을 거칩니다.

## 사용법

### 결정론적 모드 (`--no-ai`)

LLM 없이 `nmap`, `ffuf`, `katana`, `httpx`, 기술 스택 기반 `nuclei`, 기본 차분 프로브만으로 실행합니다.

```bash
bun run dev scan --target example.com --no-ai
```

`nmap` 포트 스캔 없이 특정 포트 하나만 빠르게 점검할 때는 `--skip-nmap`을 함께 지정합니다.

```bash
bun run dev scan --target localhost:8080 --skip-nmap --no-ai
```

### 서브넷 스캔 (IPv4 CIDR `/24`–`/32`)

인가된 `/24`–`/32` IPv4 CIDR을 지정하면 `nmap -sn`으로 활성 호스트를 먼저 탐색하고, 로컬 인터페이스 IP와 열린
포트가 없는 호스트를 자동 제외한 뒤 통합 리포트와 호스트별 터미널 트리로 출력합니다.

```bash
bun run dev scan --target 192.168.56.0/24 --no-ai
```

기본 터미널 트리는 `Confirmed`·`Suspected` 결과가 있는 항목만 표시하며, 탐지된 모든 호스트·서비스·엔드포인트를
보려면 `--show-all`을 함께 지정합니다.

스캔 없이 활성 호스트만 확인하려면 `--ping-only`를 지정하세요. 호스트를 한 줄에 하나씩 출력하고 종료하므로, 원하는
호스트를 골라 해당 대상으로 `scan`을 다시 실행할 수 있습니다.

```bash
bun run dev scan --target 192.168.56.0/24 --ping-only
```

### 하이브리드 모드 (Ollama / OpenAI 호환 API)

OpenAI 호환 `/v1/chat/completions` 엔드포인트를 연결하면 다단계 인증·토큰 체이닝 가설까지 함께 검증합니다.

```bash
export LLM_BASE_URL="http://localhost:11434"
export LLM_MODEL="qwen2.5:14b"
export LLM_API_KEY="sk-..." # 로컬 Ollama 사용 시 생략 가능

bun run dev scan --target example.com
```

> [!NOTE]
> `LLM_BASE_URL`이 비어 있거나 연결에 실패해도 스캔을 멈추지 않고 `--no-ai` 모드로 자동 전환됩니다.

### 패치 후 재검증 (`verify`) 및 정찰 결과(`graph.json`) 재사용

컴파일된 템플릿으로 빠르게 재검증하거나, 저장된 `graph.json`을 불러와 `nmap`·`ffuf`·`katana`·`httpx` 단계를
모두 생략하고(이미 핑거프린팅된 기술 스택·컨텍스트 재사용) 검증만 다시 실행할 수 있습니다.

```bash
# 로컬 Nuclei 템플릿 데이터베이스 수동 업데이트(nuclei -ut)
bun run dev update --templates

# 재스캔: Recon/nuclei/프로브/LLM 결과를 캐시(<output>/cache, TTL 1시간)에서 재사용, --no-cache 지정 시 전부 새로 수행
bun run dev scan --target localhost:8080
bun run dev scan --target 10.0.0.5 --target 192.168.56.0/24 --cache-ttl 600000

# Recon과 Nuclei 모두 생략 후 Verify(휴리스틱·LLM) -> Compile -> Report만 단독 실행
bun run dev verify --graph ./difflux-output/graph.json

# 스캔 없이 저장된 graph.json + report.json으로 최종 터미널 트리 재출력 / 이력 조회 / 비교
bun run dev report --show-all
bun run dev report --list
bun run dev report --diff <이전-run-id>
```

- **캐시**: 대상 호스트별 해시 이름 디렉터리에 저장됩니다. Recon은 실행·옵션 단위로, nuclei 대상·서비스, 검증 프로브,
  LLM 플랜은 항목 단위로 캐시되어 새로 생기거나 바뀐 항목만 다시 검사합니다. 파일마다 TTL이 따로 적용되고,
  타임아웃·실패가 있었던 결과는 캐시하지 않습니다.
- **`--target` 없이 `--graph` 사용**: `graph.json`에서 `TargetScope`를 복원하며, 다른 `--target`을 주면 오류가 납니다.
- **`update --templates`**: 로컬 Nuclei 템플릿 데이터베이스를 갱신합니다(`nuclei -ut`). `scan --update template`은
  스캔 전에 동일한 갱신을 먼저 수행합니다.

### CLI 옵션

#### 최상위 (Top-Level)

| 옵션            | 설명            | 기본값 |
| --------------- | --------------- | ------ |
| `-v, --version` | CLI 버전 출력   | -      |
| `-h, --help`    | 도움말 출력     | -      |

#### `scan`

| 옵션                      | 설명                                                      | 기본값                 |
| ------------------------- | --------------------------------------------------------- | ---------------------- |
| `-t, --target <target>`   | 대상 호스트, IP, `host:port`, URL, CIDR (반복 지정 가능)  | -                      |
| `--no-cache`              | Recon·nuclei·검증·LLM 캐시 비활성화                       | `false`                |
| `--cache-ttl <ms>`        | 캐시 파일별 유효 시간, 만료 시 삭제, `0`이면 캐시 안 함   | `3600000` (1h)         |
| `--no-ai`                 | LLM 호출 없이 결정론적 모드로만 실행                      | `false`                |
| `--no-probe-policy`       | 안전장치·요청 상한 전체 해제 — 인가 대상 전용             | `false`                |
| `--no-fuzz`               | 정찰 시 `ffuf` 경로 탐색 생략                             | `false`                |
| `-w, --wordlist <path>`   | `ffuf`에 전달할 커스텀 워드리스트 파일 경로               | `wordlists/common.txt` |
| `-o, --output <dir>`      | 리포트, 메트릭, 템플릿 저장 경로                          | `./difflux-output`     |
| `--top-ports [n]`         | `nmap` 상위 `n`개 포트 스캔                               | `1000`                 |
| `--full-ports`            | `nmap -p-` 전체 65,535포트 스캔                           | `false`                |
| `-p, --ports <spec>`      | `nmap -p` 포트 지정 (예: `80,443`, `1-1000`)              | -                      |
| `--skip-nmap`             | `nmap` 생략, 대상 URL 단일 포트만 점검                    | `false`                |
| `--ping-only`             | CIDR 활성 호스트만 식별 후 종료                           | `false`                |
| `--update <target>`       | 스캔 전에 리소스 업데이트 (지원: `template`)              | -                      |
| `-b, --cookie <k=v>`      | 요청에 넣을 쿠키 (여러 번 지정 가능)                      | `[]`                   |
| `-H, --header <Key: Val>` | 요청에 넣을 커스텀 헤더 (여러 번 지정 가능)               | `{}`                   |
| `-c, --concurrency <n>`   | 동시 HTTP 프로브 최대 수                                  | `5`                    |
| `--http-timeout <ms>`     | HTTP 요청 타임아웃 (ms)                                   | `10000`                |
| `--scanner-timeout <ms>`  | 외부 스캐너 서브프로세스 타임아웃 (ms)                    | `none`                 |
| `--llm-timeout <ms>`      | LLM API 요청 타임아웃 (ms)                                | `120000`               |
| `-v, --verbose`           | `[debug][Stage]` 상세 로그(stderr) 및 최종 트리 요약 출력 | `false`                |
| `-q, --quiet`             | 진행 요약·트리 생략, 경고/오류 및 `[DONE]`만 출력         | `false`                |
| `--no-color`              | ANSI 컬러 출력 비활성화 (`NO_COLOR` / non-TTY 자동 감지)  | `false`                |
| `-a, --show-all`          | 결과 없는 서비스·엔드포인트까지 터미널 트리에 모두 출력   | `false`                |

> [!CAUTION]
> `--no-probe-policy`는 하드코딩된 안전장치를 전부 끕니다. 파괴적 페이로드 필터, 상태 변경 메서드/엔드포인트 차단,
> 자격증명 제출 차단, 엔드포인트별 요청 상한이 모두 비활성화됩니다. **대상에 대한 자동 검사는 없으므로**, 인가된
> 시스템(예: 로컬 VM·사설 랩)에만 사용할 책임은 전적으로 사용자에게 있습니다. `TargetScope` 잠금은 그대로 유지되어
> 프로브가 대상 호스트를 벗어나지는 못하지만, 운영 환경이나 제3자 시스템에는 절대 사용하지 마세요.

#### `verify`

| 옵션                      | 설명                                                       | 기본값                |
| ------------------------- | ---------------------------------------------------------- | --------------------- |
| `-t, --target <target>`   | 대상 호스트, IP, `host:port`, URL (`--graph` 시 생략 가능) | -                     |
| `-g, --graph [path]`      | 저장된 `graph.json` 대상 검증 (`Recon`·`Nuclei` 생략)      | `<output>/graph.json` |
| `--no-ai`                 | LLM 호출 없이 결정론적 모드로만 실행                       | `false`               |
| `--no-probe-policy`       | 안전장치·요청 상한 전체 해제 — 인가 대상 전용              | `false`               |
| `-o, --output <dir>`      | 리포트, 메트릭, 템플릿 저장 경로 (`--graph` 모드)          | `./difflux-output`    |
| `-b, --cookie <k=v>`      | 요청에 넣을 쿠키 (여러 번 지정 가능)                       | `[]`                  |
| `-H, --header <Key: Val>` | 요청에 넣을 커스텀 헤더 (여러 번 지정 가능)                | `{}`                  |
| `-c, --concurrency <n>`   | 동시 HTTP 프로브 최대 수                                   | `5`                   |
| `--http-timeout <ms>`     | HTTP 요청 타임아웃 (ms)                                    | `10000`               |
| `--scanner-timeout <ms>`  | 외부 스캐너 서브프로세스 타임아웃 (ms)                     | `none`                |
| `--llm-timeout <ms>`      | LLM API 요청 타임아웃 (ms)                                 | `120000`              |
| `-v, --verbose`           | `[debug][Stage]` 상세 로그(stderr) 및 최종 트리 요약 출력  | `false`               |
| `-q, --quiet`             | 진행 요약·트리 생략, 경고/오류 및 `[DONE]`만 출력          | `false`               |
| `--no-color`              | ANSI 컬러 출력 비활성화 (`NO_COLOR` / non-TTY 자동 감지)   | `false`               |
| `-a, --show-all`          | 결과 없는 서비스·엔드포인트까지 터미널 트리에 모두 출력    | `false`               |

#### `report`

| 옵션                   | 설명                                                          | 기본값             |
| ---------------------- | ------------------------------------------------------------- | ------------------ |
| `[run]`                | 과거 실행 ID (`history/<id>`) 또는 디렉터리 경로 (위치 인자)  | `latest`           |
| `-o, --output <dir>`   | `graph.json`, `report.json`, `history/`가 저장된 디렉터리     | `./difflux-output` |
| `-l, --list`           | `<output>/history/`에 백업된 스캔 이력 목록 출력              | `false`            |
| `-d, --diff <runs...>` | 두 실행 결과 비교 (`<prev> [curr]`, `curr` 생략 시 최신 비교) | -                  |
| `-a, --show-all`       | 결과 없는 서비스·엔드포인트까지 터미널 트리에 모두 출력       | `false`            |
| `--no-color`           | ANSI 컬러 출력 비활성화 (`NO_COLOR` / non-TTY 자동 감지)      | `false`            |

#### `doctor`

| 옵션                  | 설명               | 기본값  |
| --------------------- | ------------------ | ------- |
| `--http-timeout <ms>` | 점검 타임아웃 (ms) | `10000` |

#### `models`

| 옵션                  | 설명               | 기본값  |
| --------------------- | ------------------ | ------- |
| `--http-timeout <ms>` | 요청 타임아웃 (ms) | `10000` |

#### `update`

| 옵션                     | 설명                                               | 기본값  |
| ------------------------ | -------------------------------------------------- | ------- |
| `--templates`            | 로컬 Nuclei 템플릿 데이터베이스 갱신(`nuclei -ut`) | -       |
| `--scanner-timeout <ms>` | 외부 스캐너 서브프로세스 타임아웃 (ms)             | `none`  |
| `-v, --verbose`          | stderr에 `[debug][Update]` 로그 출력               | `false` |
| `-q, --quiet`            | 진행 표시 억제, 경고/오류와 `[DONE]`만 출력        | `false` |
| `--no-color`             | ANSI 색상 비활성화(`NO_COLOR`/비 TTY도 반영)       | `false` |

## Docker

간편 구성을 위해 `nmap`, `ffuf`, `katana`, `httpx`, `nuclei`가 포함된 `kimzuni/difflux:latest` 이미지를 제공합니다.

### Docker Compose

```bash
docker compose run --rm difflux doctor
docker compose run --rm difflux scan --target example.com --no-ai
docker compose run --rm difflux scan --target localhost:8080 --skip-nmap --no-ai
```

`docker-compose.yml`은 `kimzuni/difflux:latest` 이미지를 사용하며 `.env` 파일이 있으면 자동으로 불러옵니다.
결과물은 `./difflux-output`(`/app/difflux-output`)에 저장되고, `./wordlists`(`/app/wordlists`)에 `common.txt`가
없으면 내장 기본 파일이 자동 생성되며, Nuclei 템플릿은 `nuclei-templates` 볼륨에 유지됩니다.

### Docker CLI

```bash
docker run --rm --network host \
  -v "$(pwd)/difflux-output:/app/difflux-output" \
  kimzuni/difflux:latest scan --target example.com --no-ai
```

하이브리드 AI 모드를 쓰려면 `--env-file .env` 옵션을 함께 전달합니다.

오프라인 환경 등에서 Nuclei 템플릿을 이미지에 미리 포함해 빌드하려면 (기본값은 이미지 용량을 줄이기 위해 비활성화)
`docker build` 시 `--build-arg PRELOAD_NUCLEI_TEMPLATES=true`를 지정하세요.

> [!NOTE]
> `docker-compose.yml`은 기본적으로 `host.docker.internal`을 지원합니다. Linux에서 호스트의 `localhost`나 로컬
> VM에 직접 접근하려면 `network_mode: host` 주석을 해제(`extra_hosts` 제거)하거나 `docker run --network host`를
> 사용하세요.

## 결과물 구조

```text
difflux-output/
├── graph.json               # 저장된 AttackSurfaceGraph (verify --graph로 재사용)
├── cache/<target-hash>/     # meta.json + recon/(실행 단위), nuclei/ verify/ llm/(항목 단위), TTL 적용
├── report.md                # 심각도순 리포트, 차분 근거, 재현용 curl, 대응 방안
├── report.json              # 자동화 연동용 JSON 리포트
├── metrics.json             # 단계별 소요 시간, 프로브·가설 수, 토큰 사용량, 오탐 통계
├── history/                 # 실행별 자동 백업 (<target>_<YYYYMMDD-HHmmss>/)
├── templates/
│   └── difflux-*.yaml       # Confirmed 결과에서 생성·검증된 Nuclei v3 템플릿
└── .update-check.json       # 최신 릴리스 확인 캐시 (1시간마다 갱신)
```

> [!NOTE]
> 실행할 때마다(`--help`/`--version` 제외) GitHub 최신 릴리스를 확인해 새 버전이 있으면 한 줄로 알려줍니다. 결과는
> 반복 요청을 막기 위해 `<output>/.update-check.json`에 1시간 동안 캐시되며, 중간에 오류가 나면 조용히 넘어갑니다.
> `DIFFLUX_NO_UPDATE_CHECK`에 비어 있지 않은 값을 설정하거나 `-q`/`--quiet`를 사용하면 체크 자체를 건너뜁니다.

## 요구 사항

- [Bun](https://bun.sh) `>= 1.4.5`
- `PATH`에 설치된 바이너리:
  + `nmap`
  + `ffuf` (선택, `--no-fuzz`로 생략 가능)
  + `katana`
  + `httpx` (선택, 기술 스택 핑거프린팅 및 Nuclei 태그 라우팅)
  + `nuclei`

`bun run dev doctor`로 바이너리 설치 여부와 `LLM_BASE_URL` 연결 상태를 확인할 수 있고, `bun run dev models`로
연결된 서버의 모델 목록만 출력할 수 있습니다.

## 개발 명령어

```bash
bun run test         # 단위 및 통합 테스트
bun run typecheck    # 타입 체크
bun run lint:eslint  # ESLint 검사
bun run build        # dist/index.js 번들 빌드
```
