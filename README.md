# Splunk 복제기

Splunk A의 인덱스를 기간과 sourcetype으로 골라 B로 옮깁니다. `date_*`와 csv·json의 인덱싱된 필드도 함께 옮깁니다.

    A 검색 헤드(8089) → 이 컴퓨터 → B의 HEC(8088)
                                   ↘ B 검색 헤드(8089)에서 건수·중복 확인

![보낼 내용을 검색 결과처럼 미리 보는 화면](docs/preview.png)

## B 준비
1. 대상 인덱스와 시험용 인덱스를 만듭니다.
2. HEC를 켜고 토큰을 만듭니다. 토큰의 허용 인덱스에 위 두 인덱스를 넣습니다.
3. 화면의 `연결`에서 `replicator_receiver.tgz`를 받아 설치합니다.
   - HEC를 인덱서가 받으면: 클러스터 매니저의 `etc/manager-apps/`에 풀고 번들을 배포합니다(인덱서가 재시작될 수 있습니다).
   - HEC를 헤비 포워더가 받으면: 그 포워더의 `etc/apps/`에 풀고 재시작합니다.
   - 검색 헤드에도 설치하면 `rep_id=값`으로 검색할 수 있습니다. 없으면 `rep_id::값`으로 검색합니다.

계정에는 해당 인덱스 검색 권한이 필요합니다. A 계정에 `run_walklex` 권한이 있으면 드문 필드를 빨리 찾습니다. 없으면 이벤트를 직접 훑습니다(300만 건까지).

## 실행

실행 파일 하나면 됩니다. 따로 설치할 것은 없습니다. [Releases](https://github.com/hyunhonoh/splunk-replicator/releases)에서 받습니다.

- **윈도우**: `splunk-replicator-windows-x64.exe`를 두 번 누릅니다. 서명이 없어 "Windows의 PC 보호" 창이 뜨면 `추가 정보 > 실행`을 누릅니다.
- **리눅스·WSL**: `chmod +x splunk-replicator-linux-x64 && ./splunk-replicator-linux-x64`

브라우저에서 http://127.0.0.1:8765 이 열립니다. 검은 창(터미널)을 닫거나 Ctrl+C를 누르면 끝납니다.
작업 기록은 실행 파일 옆 `data` 폴더에 남습니다. `--port 번호`, `--data 폴더`, `--no-open`(브라우저 열지 않음)을 쓸 수 있습니다.

접속이 안 되면 같은 컴퓨터에서 확인합니다:

    curl -k https://A검색헤드:8089/services/server/info
    curl -k https://B-HEC:8088/services/collector/health

첫 명령은 로그인하라는 응답(401)이나 서버 정보가, 두 번째는 `HEC is healthy`가 나오면 됩니다.
윈도우에서는 되는데 WSL에서만 안 되면(회사 VPN에서 흔함) 윈도우용 exe를 쓰세요.

### 연결 입력 예
![연결 화면](docs/connect.png)

| 칸 | 예 |
|---|---|
| A 관리 주소 | `https://10.10.1.20:8089` — 검색 헤드의 관리 포트. 브라우저로 여는 8000이 아닙니다 |
| A 계정·비밀번호 | Splunk 로그인 계정. SSO만 쓰면 비워 두고 인증 토큰을 넣습니다 |
| B HEC 주소 | `https://10.20.1.31:8088, https://10.20.1.32:8088` — 인덱서들을 쉼표로, 또는 로드밸런서 주소 하나 |
| B HEC 토큰 | `설정 > 데이터 입력 > HTTP Event Collector`에서 만든 값 |
| B 관리 주소 | `https://10.20.1.20:8089` — B 검색 헤드 |
| TLS 인증서 확인 | Splunk 기본(자체 서명) 인증서면 끕니다 |

### 순서
1. **조사** — A 인덱스 이름과 기간을 넣습니다. 기본은 그 기간의 **모든 sourcetype**이고, 골라서 일부만 보낼 수도 있습니다.
2. **보낼 내용 확인** — 고른 이벤트를 검색 결과처럼 보여 줍니다. A에서 읽기만 합니다.
3. **옵션**, **표본 보내 보기** — B 시험 인덱스에 몇 건을 실제로 넣어 A와 비교합니다.
   ![표본 비교 화면](docs/sample.png)
4. **작업 만들기 → 복제 시작**
   ![진행 화면](docs/progress.png)

도구를 껐다 켜면 다시 연결한 뒤 `이어하기`를 누릅니다.
조사 결과에 나오는 인덱서 대수가 실제와 같은지 확인하세요. 인덱서가 꺼져 있으면 Splunk가 경고 없이 일부만 돌려줄 때가 있습니다.

## 추적 필드
| 필드 | 내용 |
|---|---|
| `rep_id` | 원본 이벤트마다 고유한 값 |
| `rep_src` | 원본 인덱스 |
| `rep_job` | 작업 번호 |

B에서 중복 직접 확인: `| tstats count where index=대상 by rep_id | where count>1`

## 알아둘 점
- `_indextime`은 옮긴 시각이 됩니다.
- `collect`로 만든 stash 이벤트에는 B에서 `punct`가 추가됩니다.
- 조사한 뒤 A에 새로 들어온 이벤트는 옮기지 않습니다. 지난 기간을 고르세요.
- 메트릭 인덱스는 지원하지 않습니다.
- `data/`에 전송 중인 원본 이벤트가 잠시 저장되고, B에서 확인되면 지워집니다.

## 직접 빌드
    cargo build --release        # target/release/splunk-replicator

## 시험
- `cargo test`, `python3 tests/fake.py` — Splunk 없이 프로그램 흐름만 확인합니다. GitHub Actions가 윈도우와 리눅스에서 실행합니다.
- `tests/cluster/` — Docker로 클러스터 2개(매니저 1, 인덱서 2, 검색 헤드 1씩)를 띄웁니다. `up.sh`와 `test.py` 맨 위를 보세요.
- `tests/e2e.py` — 이름이 정해진 시험용 인덱스와 데이터가 있는 Splunk가 필요합니다. 운영 서버에서 실행하지 마세요.

시험에는 Python 3.9 이상이 필요합니다. 다른 실행 파일을 시험하려면 `REP_SERVER`에 경로를 넣습니다.
