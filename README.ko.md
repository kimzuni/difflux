# difflux

[English](./README.md) | **한국어**

> [!CAUTION]
> 본인 소유이거나 사전 허가를 받은 등 테스트 권한이 있는 대상에만 사용하세요.
> 이에 대한 책임은 모두 사용자 본인에게 있습니다.

`difflux`는 블랙박스 기반 취약점 스캔 CLI 도구입니다.
`nmap`, `ffuf`, `katana`, `httpx`, `nuclei`를 하나의 공격 표면 그래프로 합치고,
모든 프로브를 기록된 HTTP 기준 응답과 비교해 오탐을 걸러내고, 확정된 결과를 재실행 가능한
[Nuclei](https://github.com/projectdiscovery/nuclei) v3 템플릿으로 컴파일합니다.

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

- **정찰 → 그래프** — `nmap` → `ffuf` → `katana`(선택적 `httpx` 핑거프린팅 포함)를
  엔드포인트, 파라미터, 기술 스택으로 중복 제거한 `graph.json`으로 병합합니다.
- **스캔 → 검증** — 기술 태그 `nuclei`와 차분 프로브를 결합하며,
  측정 가능한 신호가 있을 때만 `Confirmed`로 승격하고 soft-404, 영향 없는 반사는 `False Positives`로 걸러냅니다.
- **컴파일 → 리포트** — 확정된 결과를 `nuclei -validate`로 검증한 v3 템플릿으로 만들고,
  재현 가능한 `curl` PoC와 기준 응답 대비 근거를 `report.md`에 담습니다.
- **안전장치** — 엄격한 스코프 잠금, 비파괴 페이로드 필터, 엔드포인트별 요청 상한, 동시성 제한을
  모두 코드로 강제합니다.

선택적 **하이브리드 모드**는 OpenAI 호환 엔드포인트(로컬 Ollama 또는 클라우드)를 연결해 LLM이 앱 로직/IDOR/인증 우회 가설을 제안하게 합니다.
만약 없을 경우 완전 결정론적 휴리스틱(`--no-ai`)으로 동작합니다.

## 설치

먼저 이 저장소를 다운로드합니다.

### Docker

```bash
docker compose run --rm difflux --help
```

### with Bun

이 경우에는 `nuclei` 등 `difflux`에서 사용되는 도구를 직접 설치해야 합니다.

```bash
bun install
bun difflux doctor  # 스캐너 바이너리 + LLM 연결 확인
bun difflux --help
```

### Binary Build with Bun

바이너리로 직접 빌드하여 사용할 수 있습니다.
`dist` 폴더 하위에 저장됩니다.

```bash
bun install
bun run build:amd64
bun run build:arm64
```

## 사용법

> [!NOTE]
> 명령어는 편의를 위해 `difflux`로 작성합니다.
> 사용법에 따라 적절하게 바꿔 사용하세요.

```bash
# 결정론적 스캔 (LLM 호출 없음)
difflux scan --target example.com --no-ai

# nmap 없이 단일 포트만 점검
difflux scan --target localhost:8080 --skip-nmap --no-ai

# 하이브리드 모드: OpenAI 호환 엔드포인트 지정
LLM_BASE_URL=http://localhost:11434 LLM_MODEL=qwen2.5:14b difflux scan --target example.com

# 서브넷 스윕 (IPv4 /24–/32): 활성 호스트 탐색 후 하나의 리포트로 병합
difflux scan --target 192.168.56.0/24 --no-ai
difflux scan --target 192.168.56.0/24 --ping-only   # 활성 호스트만 출력 후 종료

# 저장된 그래프에서 엔드포인트 재검증 (Recon~Nuclei 생략)
difflux verify --graph ./difflux-output/graph.json

# 리포트 및 히스토리 (스캔 없음)
difflux report --list                # <output>/history/ 아래 아카이브 목록
difflux report --diff <prev-run-id>  # 과거 실행과 최신 실행 비교

# 로컬 Nuclei 템플릿 DB 갱신 (nuclei -ut)
difflux update --templates
```

## CLI 옵션

### 최상위

| 옵션            | 설명          | 기본값 |
| --------------- | ------------- | ------ |
| `-v, --version` | CLI 버전 출력 | -      |
| `-h, --help`    | 도움말 출력   | -      |

### `scan`

| 옵션                      | 설명                                                                  | 기본값                 |
| ------------------------- | --------------------------------------------------------------------- | ---------------------- |
| `-t, --target <target>`   | 대상 호스트, IP, `host:port`, URL, CIDR (`/24`–`/32`). 반복 지정 가능 | -                      |
| `--no-cache`              | 캐시 읽기/쓰기 비활성화                                               | `false`                |
| `--cache-ttl <ms>`        | 캐시 유효 시간, 만료 시 삭제, `0`이면 비활성화                        | `3600000` (1h)         |
| `--no-ai`                 | LLM 호출 없이 결정론적 모드로만 실행                                  | `false`                |
| `--no-probe-policy`       | 안전장치, 요청 상한 해제                                              | `false`                |
| `--no-fuzz`               | 정찰 시 `ffuf` 기반 경로 탐색 과정 생략                               | `false`                |
| `-w, --wordlist <path>`   | `ffuf`에 전달할 커스텀 워드리스트 파일 경로                           | `wordlists/common.txt` |
| `-o, --output <dir>`      | 리포트/메트릭/템플릿 저장 디렉터리                                    | `./difflux-output`     |
| `--top-ports [n]`         | `nmap`으로 상위 `n`개 포트 스캔                                       | `1000`                 |
| `--full-ports`            | `nmap -p-`로 전체 TCP 포트 스캔                                       | `false`                |
| `-p, --ports <spec>`      | `nmap -p` 포트 지정 (예: `80,443`, `1-1000`)                          | -                      |
| `--skip-nmap`             | `nmap` 생략, `<target>`에서 구성된 포트만 점검                        | `false`                |
| `--ping-only`             | `nmap` 기반 CIDR의 활성 호스트만 탐색                                 | `false`                |
| `--update <target>`       | 스캔 전 리소스 업데이트                                               | -                      |
| `-b, --cookie <k=v>`      | 쿠키 헤더 항목 (반복 지정 가능)                                       | `[]`                   |
| `-H, --header <Key: Val>` | 커스텀 HTTP 헤더 (반복 지정 가능)                                     | `{}`                   |
| `-c, --concurrency <n>`   | 동시 아웃바운드 HTTP 프로브 최대 수                                   | `5`                    |
| `--http-timeout <ms>`     | HTTP 요청 타임아웃 (ms)                                               | `10000`                |
| `--scanner-timeout <ms>`  | 외부 스캐너 서브프로세스 타임아웃 (ms)                                | `none`                 |
| `--llm-timeout <ms>`      | LLM API 요청 타임아웃 (ms)                                            | `120000`               |
| `-v, --verbose`           | `[1234-12-34 12:34:56][Stage]` 로그(stderr)와 최종 트리 요약 출력     | `false`                |
| `-q, --quiet`             | 진행 및 결과 트리 생략, 경고/오류와 `[DONE]`만 출력                   | `false`                |
| `--no-color`              | ANSI 컬러 출력 비활성화 (`NO_COLOR`/non-TTY 자동 감지)                | `false`                |
| `-a, --show-all`          | 결과 없는 서비스 및 엔드포인트까지 터미널 트리에 모두 출력            | `false`                |

> [!CAUTION]
> `--no-probe-policy`는 안전장치를 비활성화합니다.
> 파괴적 페이로드 필터, 상태 변경 메서드/엔드포인트 차단, 자격 증명 제출 차단, 엔드포인트별 요청 상한이 모두 비활성화됩니다.
> 자동 대상 검사가 없으므로, 테스트 권한이 있는 시스템(로컬 VM이나 사설 랩 등)에만 사용하세요.
> 단, `<target>` 범위에서 벗어난 프로브는 여전히 차단됩니다.

### `verify`

| 옵션                      | 설명                                                                  | 기본값                |
| ------------------------- | --------------------------------------------------------------------- | --------------------- |
| `-t, --target <target>`   | `--graph` 시 생략 가능                                                | -                     |
| `-g, --graph [path]`      | 저장된 데이터 기반 엔드포인트 검증                                    | `<output>/graph.json` |
| `--no-ai`                 | LLM 호출 없이 결정론적 모드로만 실행                                  | `false`               |
| `--no-probe-policy`       | 안전장치, 요청 상한 해제                                              | `false`               |
| `-o, --output <dir>`      | 리포트/메트릭/템플릿 저장 디렉터리 (`--graph` 모드)                   | `./difflux-output`    |
| `-b, --cookie <k=v>`      | 쿠키 헤더 항목 (반복 지정 가능)                                       | `[]`                  |
| `-H, --header <Key: Val>` | 커스텀 HTTP 헤더 (반복 지정 가능)                                     | `{}`                  |
| `-c, --concurrency <n>`   | 동시 아웃바운드 HTTP 프로브 최대 수                                   | `5`                   |
| `--http-timeout <ms>`     | HTTP 요청 타임아웃 (ms)                                               | `10000`               |
| `--scanner-timeout <ms>`  | 외부 스캐너 서브프로세스 타임아웃 (ms)                                | `none`                |
| `--llm-timeout <ms>`      | LLM API 요청 타임아웃 (ms)                                            | `120000`              |
| `-v, --verbose`           | `[1234-12-34 12:34:56][Stage]` 로그(stderr)와 최종 트리 요약 출력     | `false`               |
| `-q, --quiet`             | 진행 및 결과 트리 생략, 경고/오류와 `[DONE]`만 출력                   | `false`               |
| `--no-color`              | ANSI 컬러 출력 비활성화 (`NO_COLOR`/non-TTY 자동 감지)                | `false`               |
| `-a, --show-all`          | 결과 없는 서비스 및 엔드포인트까지 터미널 트리에 모두 출력            | `false`               |

### `report`

| 옵션                   | 설명                                                               | 기본값             |
| ---------------------- | ------------------------------------------------------------------ | ------------------ |
| `[run]`                | 아카이브된 실행 ID (`history/<id>`) 또는 디렉터리 경로 (위치 인자) | `latest`           |
| `-o, --output <dir>`   | `graph.json`, `report.json`, `history/`가 저장된 디렉터리          | `./difflux-output` |
| `-l, --list`           | `<output>/history/`의 아카이브된 실행 목록 출력                    | `false`            |
| `-d, --diff <runs...>` | 두 실행 비교 (`<prev> [curr]`. `curr` 기본값은 `latest`)           | -                  |
| `--no-color`           | ANSI 컬러 출력 비활성화 (`NO_COLOR`/non-TTY 자동 감지)             | `false`            |
| `-a, --show-all`       | 결과 없는 서비스 및 엔드포인트까지 터미널 트리에 모두 출력         | `false`            |

### `doctor` / `models`

| 옵션                  | 설명                      | 기본값  |
| --------------------- | ------------------------- | ------- |
| `--http-timeout <ms>` | 점검 / 요청 타임아웃 (ms) | `10000` |

### `update`

| 옵션                     | 설명                                                   | 기본값  |
| ------------------------ | ------------------------------------------------------ | ------- |
| `--templates`            | 로컬 Nuclei 템플릿 DB 업데이트 (`nuclei -ut`)          | -       |
| `--scanner-timeout <ms>` | 외부 스캐너 서브프로세스 타임아웃 (ms)                 | `none`  |
| `-v, --verbose`          | `[debug][Update]` 로그(stderr) 출력                    | `false` |
| `-q, --quiet`            | 진행 생략, 경고/오류와 `[DONE]`만 출력                 | `false` |
| `--no-color`             | ANSI 컬러 출력 비활성화 (`NO_COLOR`/non-TTY 자동 감지) | `false` |

## 환경변수

하이브리드 AI 모드는 `LLM_BASE_URL`이 설정된 경우에만 자동 활성화됩니다.

| 변수                      | 용도                                                            | 기본값        |
| ------------------------- | --------------------------------------------------------------- | ------------- |
| `LLM_BASE_URL`            | OpenAI 호환 base URL                                            | - (`--no-ai`) |
| `LLM_MODEL`               | 하이브리드 플래닝에 사용할 모델 이름                            | `gpt-4o-mini` |
| `LLM_API_KEY`             | LLM 엔드포인트 API 키                                           | -             |
| `DIFFLUX_NO_UPDATE_CHECK` | 임의의 값 구성 시 최신 릴리스 확인 생략                         | -             |
| `NO_COLOR`                | 임의의 값 구성 시 ANSI 컬러 출력 비활성화 (`--no-color`와 동일) | -             |

최신 릴리스 확인 결과는 캐시되어 1시간 내 재실행 시 확인이 생략됩니다.
더 새로운 버전이 배포된 경우 알림을 출력합니다.

## 결과물 구조

```text
difflux-output/
├── graph.json               # 저장된 AttackSurfaceGraph (verify --graph로 재사용)
├── cache/<target-hash>/     # recon/ (실행별), nuclei/ verify/ llm/ (항목별), TTL 적용
├── report.md                # 심각도순 결과, 차분 근거, curl PoC, 대응 방안
├── report.json              # 구조화된 JSON 리포트
├── metrics.json             # 스테이지 시간, 프로브/가설 수, 토큰 사용량, 오탐 통계
├── history/                 # 실행별 타임스탬프 아카이브 (<target>_<YYYYMMDD-HHmmss>/)
├── templates/               # Confirmed 결과용 검증된 Nuclei v3 템플릿 (difflux-*.yaml)
└── .update-check.json       # 최신 릴리스 확인 캐시 (매시간 갱신)
```

## 개발 및 기여

```bash
bun run dev <cmd>    # 소스에서 CLI 실행
bun run check        # 타입 체크 + 테스트 + 린트
bun run build        # dist/index.js 번들 빌드
```
