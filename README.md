# Tiny Second-hand Shopping Platform

보안 코딩 실습 과제로 만든 작은 중고거래 플랫폼입니다. 회원가입, 상품 등록, 채팅, 신고, 송금처럼 과제에서 요구한 기능을 한 번에 확인할 수 있도록 구성했습니다.

실행 환경 차이 때문에 막히지 않도록 외부 패키지는 사용하지 않았습니다. `python3` 표준 라이브러리만으로 실행되며, 데이터는 SQLite에 저장하고 상품 이미지는 로컬 업로드 폴더에 보관합니다.

## 주요 기능

- 회원가입, 로그인, 로그아웃
- 마이페이지에서 자기소개 수정, 비밀번호 변경, 보유 잔액 및 송금 내역 확인
- 사용자 프로필 조회
- 상품 등록, 목록 조회, 검색, 상세 보기, 수정, 삭제
- 상품 이미지 업로드
- 전체 채팅과 1:1 채팅
- 사용자 간 송금
- 상품/사용자 신고
- 신고 3회 이상 누적 시 상품 자동 차단 또는 사용자 자동 정지
- 관리자 대시보드에서 사용자 정지/해제, 상품 차단/해제, 신고 처리

## 보안 구현 요약

- 비밀번호는 PBKDF2-HMAC-SHA256, 사용자별 salt, 기본 310,000회 반복으로 저장합니다.
- 세션은 서버 DB에서 관리하고, 쿠키에는 랜덤 세션 토큰만 저장합니다.
- 세션 쿠키에 `HttpOnly`, `SameSite=Lax`, `Path=/`, `Max-Age`를 적용합니다.
- 인증된 상태 변경 요청에는 CSRF 토큰을 검증합니다.
- SQL은 모두 파라미터 바인딩으로 실행합니다.
- 사용자 입력은 HTML 출력 시 escape합니다.
- 업로드 파일은 확장자, 크기, magic byte를 검증하고 원본 파일명을 저장하지 않습니다.
- 상품 수정/삭제, 관리자 기능, 채팅, 송금에는 권한 검사를 적용합니다.
- CSP, X-Frame-Options, X-Content-Type-Options 등 보안 헤더를 설정합니다.
- 로그인 실패가 반복되면 IP 기준으로 일정 시간 제한합니다.

구체적인 점검 항목은 [SECURITY_CHECKLIST.md](SECURITY_CHECKLIST.md)에 정리했습니다.

## 실행 환경

- Python 3.10 이상
- 추가 Python 패키지 불필요
- 기본 포트: `127.0.0.1:8000`

## 설치 및 실행

```bash
python3 app.py init-db
python3 app.py runserver 127.0.0.1 8000
```

브라우저에서 `http://127.0.0.1:8000`에 접속합니다.

## 관리자 계정 생성

관리자 계정은 환경 변수로 직접 생성합니다. 데모 계정 대신 직접 만든 관리자 계정을 사용하는 편이 안전합니다.

```bash
APP_ADMIN_USERNAME=admin \
APP_ADMIN_EMAIL=admin@example.com \
APP_ADMIN_PASSWORD='ChangeThisAdmin123' \
python3 app.py create-admin
```

## 데모 데이터 생성

기능을 빠르게 확인하고 싶을 때만 사용합니다. 공개 저장소나 실제 배포 환경에서는 데모 계정을 그대로 사용하지 않는 것이 좋습니다.

```bash
python3 app.py seed-demo
```

생성되는 데모 계정:

- `admin@example.com` / `AdminPass123`
- `alice@example.com` / `AlicePass123`
- `brian@example.com` / `BrianPass123`
- `chloe@example.com` / `ChloePass123`

## 테스트

```bash
python3 -m unittest discover -s tests -v
```

테스트에서 확인하는 내용은 다음과 같습니다.

- 회원가입 및 로그인
- 인증 후 CSRF 검증
- 기본 응답 보안 헤더
- 상품 이미지 업로드
- XSS 방어 출력 이스케이프
- 송금 잔액 변경 및 잔액 부족 거부
- 신고 임계값 도달 시 상품 자동 차단

## GitHub 게시

이 프로젝트는 독립 Git 저장소로 초기화되어 있습니다. GitHub에서 `simjiun/tiny-secondhand-platform` public repository를 만든 뒤 아래 명령으로 올리면 됩니다.

```bash
git remote add origin https://github.com/simjiun/tiny-secondhand-platform.git
git push -u origin main
```

## 주요 환경 변수

| 변수 | 기본값 | 설명 |
| --- | --- | --- |
| `APP_HOST` | `127.0.0.1` | 실행 호스트 |
| `APP_PORT` | `8000` | 실행 포트 |
| `APP_DATA_DIR` | `./app_data` | DB와 업로드 파일 저장 위치 |
| `APP_DB_PATH` | `./app_data/market.db` | SQLite DB 파일 경로 |
| `APP_SESSION_TTL_SECONDS` | `28800` | 세션 만료 시간 |
| `APP_COOKIE_SECURE` | `0` | HTTPS 환경에서 `1`로 설정해 Secure cookie 활성화 |
| `APP_PASSWORD_ITERATIONS` | `310000` | PBKDF2 반복 횟수 |
| `APP_REPORT_THRESHOLD` | `3` | 자동 차단/정지 신고 임계값 |
| `APP_MAX_REQUEST_BYTES` | `6291456` | 요청 본문 최대 크기 |
| `APP_MAX_IMAGE_BYTES` | `2097152` | 이미지 파일 최대 크기 |

## 보고서 PDF 생성

`REPORT.md`를 수정한 뒤 아래 명령으로 제출용 PDF를 다시 생성합니다.

```bash
python3 scripts/make_report_pdf.py
```

결과물은 `dist/TinySecondhand_Report.pdf`에 저장됩니다.
