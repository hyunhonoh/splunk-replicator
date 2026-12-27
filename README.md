<p align="center">
  <img src="docs/icon.svg" width="112" height="112" alt="Splunk 복제기 아이콘">
</p>

<h1 align="center">Splunk 복제기</h1>

<p align="center">
  Splunk A의 인덱스를 기간과 sourcetype으로 골라 B로 옮기는 도구.<br>
  디스크(버킷)를 옮길 수 없을 때, 검색과 HEC만으로 복제하고 건수까지 맞춰 봅니다.
</p>

<p align="center">
  <a href="https://github.com/hyunhonoh/splunk-replicator/releases/latest"><img src="https://img.shields.io/github/v/release/hyunhonoh/splunk-replicator?label=download" alt="최신 릴리스"></a>
  <a href="https://github.com/hyunhonoh/splunk-replicator/actions/workflows/build.yml"><img src="https://github.com/hyunhonoh/splunk-replicator/actions/workflows/build.yml/badge.svg?branch=main" alt="빌드 상태"></a>
  <img src="https://img.shields.io/badge/Windows%20%C2%B7%20Linux-x64-lightgrey" alt="Windows, Linux x64">
  <img src="https://img.shields.io/badge/Splunk-9.4%20%C2%B7%2010.4-lightgrey" alt="Splunk 9.4, 10.4에서 시험">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT 라이선스"></a>
</p>

<p align="center">
  <img src="docs/preview.png" width="760" alt="보낼 내용을 검색 결과처럼 미리 보는 화면">
</p>

## 기능

- **골라서 옮기기**: 인덱스와 기간만 넣으면 그 안의 모든 sourcetype을, 고르면 그 sourcetype만 보냅니다.
- **색인 시각으로도 고르기**: "지난달에 새로 들어온 것만"처럼 `_indextime`으로 고를 수 있습니다. `_time`이 몇 해 전이어도 함께 옮깁니다(v0.2.0 다음 판부터).
- **보내기 전에 보기**: 보낼 이벤트를 검색 결과처럼 보여 줍니다. 표본을 B의 시험 인덱스에 넣어 A와 비교한 뒤에만 시작할 수 있습니다.
- **필드 그대로**: `host`·`source`·`sourcetype`·시각은 물론 `date_*`, 헤더로 뽑은 csv 필드, 인덱싱된 json 필드, `collect`로 만든 stash도 옮깁니다.
- **빠짐과 중복 확인**: 이벤트마다 고유값(`rep_id`)을 붙여 B에서 건수를 맞춰 봅니다. 같은 기간을 다시 돌리면 빠진 것만 보냅니다.
- **이어하기**: 네트워크가 끊기거나 인덱서가 죽거나 도구를 꺼도, B를 확인하고 남은 것만 이어 보냅니다.
- **속도 조절**: 초당 전송량과 하루 전송량(라이선스 한도)을 정할 수 있습니다.
- **내 컴퓨터에서만**: 실행 파일 하나. 화면은 `127.0.0.1`에만 열리고 비밀번호와 토큰은 저장하지 않습니다.

## 구조

```mermaid
flowchart LR
  A[("Splunk A<br>검색 헤드 :8089")] -- "검색으로 읽기" --> R["Splunk 복제기<br>내 컴퓨터"]
  R -- "HEC로 보내기" --> H[("Splunk B<br>HEC :8088")]
  R -. "건수·중복 확인" .-> S[("Splunk B<br>검색 헤드 :8089")]
```

A에서는 검색만 합니다. A에 설치하거나 쓰는 것은 없습니다.

## 설치

[Releases](https://github.com/hyunhonoh/splunk-replicator/releases/latest)에서 받습니다. 따로 설치할 것은 없습니다.

| 운영체제 | 파일 | 실행 |
|---|---|---|
| Windows | `splunk-replicator-windows-x64.exe` | 두 번 누르기 |
| Linux · WSL | `splunk-replicator-linux-x64` | `chmod +x` 뒤 실행 |

브라우저에서 http://127.0.0.1:8765 이 열립니다. 터미널 창을 닫거나 Ctrl+C를 누르면 끝납니다.

> [!NOTE]
> 서명하지 않은 파일이라 "Windows의 PC 보호" 창이 뜰 수 있습니다. **추가 정보 → 실행**을 누르세요.

<details>
<summary>실행 옵션</summary>

| 옵션 | 뜻 |
|---|---|
| `--port 번호` | 화면을 열 포트(기본 8765) |
| `--data 폴더` | 작업 기록 폴더(기본: 실행 파일 옆 `data`) |
| `--no-open` | 브라우저를 열지 않음 |
| `--receiver 파일` | B에 설치할 수신 앱(.tgz)만 저장하고 끝냄 |

</details>

## B 준비

1. 대상 인덱스와 시험용 인덱스를 만듭니다.
2. HEC를 켜고 토큰을 만듭니다. 토큰의 허용 인덱스에 위 두 인덱스를 넣습니다.
3. 화면의 **연결**에서 수신 앱 `replicator_receiver.tgz`를 받아 HEC를 받는 서버에 설치합니다.
   - **인덱서가 받으면**: 클러스터 매니저의 `etc/manager-apps/`에 풀고 번들을 배포합니다. 인덱서가 재시작될 수 있습니다.
   - **헤비 포워더가 받으면**: 그 포워더의 `etc/apps/`에 풀고 재시작합니다.
   - 검색 헤드에도 설치하면 `rep_id=값`으로 검색할 수 있습니다. 없으면 `rep_id::값`으로 검색합니다.

수신 앱은 이벤트를 원래 sourcetype으로 되돌리면서, 마스킹 같은 인덱싱 변환이 두 번 적용되는 것을 막습니다.

## 사용

### 1. 연결

<img src="docs/connect.png" width="700" alt="연결 화면">

| 칸 | 넣을 값 |
|---|---|
| A 관리 주소 | `https://10.10.1.20:8089`. 검색 헤드의 관리 포트이며, 브라우저로 여는 8000이 아닙니다 |
| A 계정·비밀번호 | Splunk 로그인 계정. SSO만 쓰면 비워 두고 인증 토큰을 넣습니다 |
| B HEC 주소 | `https://10.20.1.31:8088, https://10.20.1.32:8088`처럼 인덱서를 쉼표로, 또는 로드밸런서 하나 |
| B HEC 토큰 | **설정 → 데이터 입력 → HTTP Event Collector**에서 만든 값 |
| B 관리 주소 | `https://10.20.1.20:8089`. B 검색 헤드 |
| TLS 인증서 확인 | Splunk 기본(자체 서명) 인증서면 끕니다 |

계정에는 해당 인덱스의 검색 권한이 필요합니다. A 계정에 `run_walklex` 권한이 있으면 드문 필드를 빨리 찾습니다.
없으면 이벤트를 직접 훑습니다(300만 건까지).

### 2. 고르고 확인하기

인덱스와 기간을 넣고 **조사**를 누르면 sourcetype과 건수가 나옵니다. 다음 화면에서 실제로 보낼 이벤트를 봅니다.

**기간 기준**은 두 가지입니다.

| 기준 | 옮기는 이벤트 |
|---|---|
| 이벤트 시각(`_time`) | 그 기간에 일어난 이벤트 |
| 색인 시각(`_indextime`) | 그 기간에 A에 들어온 이벤트. `_time`은 과거나 미래여도 됩니다 |

색인 시각으로 고르면 A의 전체 시간에서 찾으므로 큰 인덱스는 조사가 오래 걸릴 수 있습니다.

> [!IMPORTANT]
> 조사 결과의 인덱서 대수가 실제와 같은지 확인하세요. 인덱서가 꺼져 있으면 Splunk가 경고 없이 일부만 돌려줄 때가 있습니다.

### 3. 표본을 보내 비교하기

<img src="docs/sample.png" width="700" alt="표본 비교 화면">

### 4. 복제 시작

<img src="docs/progress.png" width="700" alt="진행 화면">

도구를 껐다 켰으면 다시 연결한 뒤 **이어하기**를 누릅니다.

## 추적 필드

| 필드 | 내용 |
|---|---|
| `rep_id` | 원본 이벤트마다 고유한 값 |
| `rep_src` | 원본 인덱스 |
| `rep_job` | 작업 번호 |

B에서 중복을 직접 확인하려면:

```spl
| tstats count where index=대상 by rep_id | where count>1
```

## 알아둘 점

- `_indextime`은 옮긴 시각이 됩니다. B에서는 원래 색인 시각을 알 수 없습니다.
- B의 보존 기간은 `_time`으로 따집니다. 오래된 이벤트는 옮긴 뒤 바로 지워질 수 있습니다.
- stash 이벤트에는 B에서 `punct`가 추가됩니다.
- 조사한 뒤 A에 새로 들어온 이벤트는 옮기지 않습니다. 지난 기간을 고르세요.
- 메트릭 인덱스는 지원하지 않습니다.
- 옮긴 양만큼 B의 라이선스 사용량이 늘어납니다.
- `data` 폴더에 전송 중인 원본 이벤트가 잠시 저장되고, B에서 확인되면 지워집니다.
- TLS 1.2(ECDHE)와 1.3만 지원합니다.

<details>
<summary>접속이 안 될 때</summary>

같은 컴퓨터에서 확인합니다.

```sh
curl -k https://A검색헤드:8089/services/server/info
curl -k https://B-HEC:8088/services/collector/health
```

첫 명령은 로그인하라는 응답(401)이나 서버 정보가, 두 번째는 `HEC is healthy`가 나오면 됩니다.
VPN을 쓰면 WSL에서만 막힐 때가 있습니다. 그때는 윈도우용 exe를 쓰세요.

</details>

## 확인한 범위

| 환경 | 시험 |
|---|---|
| Splunk 9.4.18, 10.4.6 클러스터 | 각각 14만 건을 옮겨 내용까지 대조. 전송 중 인덱서 강제 종료 포함 |
| Splunk 10.4.3 단일 서버 | 응답 끊김, 도구 강제 종료 뒤 이어하기 |
| Linux | 실제 Splunk로 전송 |
| Windows | 흉내 서버로 전체 흐름 확인. 실제 Splunk로는 아직 |

100만 건이 넘는 작업은 아직 시험하지 않았습니다. 처음에는 짧은 기간으로 해 보세요.

## 빌드와 시험

```sh
cargo build --release      # target/release/splunk-replicator
cargo test
python3 tests/fake.py      # Splunk 없이 전체 흐름 확인(Python 3.9 이상)
```

Docker로 클러스터 두 개를 띄우는 시험은 [`tests/cluster/`](tests/cluster)에 있습니다. `up.sh`와 `test.py` 맨 위를 보세요.
`tests/e2e.py`는 이름이 정해진 시험용 인덱스가 있어야 합니다. 운영 서버에서 실행하지 마세요.

## 라이선스

[MIT](LICENSE). 포함된 오픈소스 고지는 릴리스의 `THIRD-PARTY-LICENSES.txt`에 있습니다.

Splunk는 Splunk LLC의 상표입니다. 이 도구는 Splunk와 관계없는 개인 프로젝트입니다.
