# ASD URL Checker

AhnLab 클라우드 URL 평판 DB에서 도메인과 하위 호스트의 판정 결과를 조회하는 Cloudflare Worker 웹 앱입니다. 한국어 UI에서 URL을 입력하거나 JSON API를 직접 호출할 수 있습니다.

## 주요 기능

- URL, 호스트 이름, 국제화 도메인(IDN), IPv4 주소 입력 지원
- Public Suffix List(ICANN 및 PRIVATE 규칙)를 이용한 등록 가능 도메인 자동 계산
- 도메인 및 전체 호스트 판정과 관련 경로 결과 표시
- SHA-256 응답 무결성 확인 및 유효 TTL 범위 내 Cloudflare 엣지 캐시
- 반응형 화면과 시스템 다크 모드 지원

## 요구 사항

- Node.js
- pnpm
- Cloudflare 계정 및 Wrangler 배포 권한(배포 시)

## 로컬 실행

```sh
pnpm install
```

저장소에는 Wrangler 설정이 포함되어 있지 않습니다. 루트에 `wrangler.jsonc` 파일을 만들고 Worker 진입점과 정적 자산 바인딩을 설정하세요. `.gitignore`에서 이 파일은 제외됩니다.

```jsonc
{
  "$schema": "node_modules/wrangler/config-schema.json",
  "name": "asd-url-checker",
  "main": "src/index.js",
  "compatibility_date": "2026-12-14",
  "assets": {
    "directory": "./public",
    "binding": "ASSETS"
  }
}
```

개발 서버를 실행합니다.

```sh
pnpm dev
```

Wrangler가 표시하는 로컬 주소를 브라우저에서 열어 사용하세요.

## 배포

`wrangler.jsonc`를 설정한 뒤 Cloudflare에 로그인하고 배포합니다.

```sh
pnpm exec wrangler login
pnpm deploy
```

## 사용 방법

기본 화면에서 URL 또는 호스트 이름을 입력하고 **조회**를 누릅니다. 경로가 포함된 URL을 넣어도 호스트 기준으로 조회합니다. 기본적으로 Public Suffix List를 사용해 등록 가능 도메인을 계산하며, **고급: Domain 직접 지정**에서 직접 지정할 수도 있습니다. 직접 지정하는 도메인은 입력한 전체 호스트와 같거나 그 상위 도메인이어야 합니다.

화면에는 대표 판정, Domain 및 FullDomain 레코드, 그리고 응답에 포함된 경로 항목이 표시됩니다. 결과 코드는 다음과 같이 분류됩니다.

| 코드 | 의미 |
| --- | --- |
| `1` | 신뢰/허용 |
| `2` | 악성(차단) |
| `7`, `11`, `12` | 정책에 따라 차단될 수 있는 분류 |
| `8` | 차단하지 않음, 탐지 보고 |
| `0`, `4` | 판정 없음 또는 DB에 없음 |
| 그 밖의 값 | 정보 없음 |

## JSON API

```text
GET /api/check?url=<URL 또는 호스트>[&domain=<도메인>]
```

예시:

```sh
curl --get 'http://localhost:8787/api/check' \
  --data-urlencode 'url=https://www.example.com/path'
```

성공 응답에는 `query`, `hashOk`, `ttl`, `domain`, `fullDomain`, `paths`가 포함됩니다. 입력 검증 오류는 HTTP `400`, 업스트림 조회 오류는 HTTP `502`로 반환됩니다. `domain`은 선택 사항이며, 생략하면 자동 계산됩니다.

## 프로젝트 구조

- `src/index.js` — Worker 라우팅, 입력 검증, 캐시 및 API 응답
- `src/c62.js` — AhnLab c=62 요청 생성, 응답 복호화 및 파싱
- `src/psl.js` — Public Suffix List 처리
- `src/public_suffix_list.dat` — Public Suffix List 데이터
- `public/index.html` — 사용자 인터페이스
