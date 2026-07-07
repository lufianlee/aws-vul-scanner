# SNS 포스팅용

## 📝 짧은 버전 (X / Threads, 280자 내외)

Amazon Bedrock + Claude Sonnet 4.6으로 AWS 전체 환경 취약점 스캐너 만들어봤다.

19개 서비스, 6가지 보안 표준(CIS/NIST/OWASP/CSA/Well-Architected/Offensive), 공격 체이닝 탐지까지.

토큰 쿼터랑 속도 때문에 프로덕션은 아직 무리지만, 만드는 과정 자체로 배운 게 많았다.

🔗 https://github.com/lufianlee/aws-vul-scanner

---

## 💼 LinkedIn / 중간 버전

**AWS 전체 환경 취약점 스캐너를 Amazon Bedrock으로 만들어봤습니다.**

기존 룰 기반 스캐너(Prowler, ScoutSuite)들은 개별 자원 검사는 잘 하지만, 자원 간 공격 체이닝이나 오펜시브 관점의 분석은 약합니다. LLM으로 그 공백을 메울 수 있을까 해서 시도해본 프로젝트.

**만든 것**
- AWS Organization / 단일 계정 전체 자원 수집 (19개 서비스)
- Claude Sonnet 4.6 기반 취약점 분석
- 6가지 보안 표준 동시 적용 (AWS Well-Architected / OWASP / CIS / NIST / CSA / Offensive Security)
- 공격 체이닝 탐지 (privilege escalation, lateral movement, data exfiltration)
- FastAPI + Typer CLI, CSV/JSON/HTML/S3 출력

**배운 것**
- LLM의 비결정성이 컴플라이언스 리포팅에는 치명적
- Bedrock 토큰 쿼터가 스케일 발목을 잡음
- 반면 공격 체이닝 분석은 룰 기반이 못 따라오는 영역
- 실무에선 "룰 기반으로 바닥 + LLM은 체이닝 레이어"가 맞는 방향

작성했는데, 토큰 사용량이 너무 많고 검색이 느려서 아직 본격적인 프로덕션 환경에는 무리입니다. 그래도 만드는 동안 고민 자체로 유의미한 시도였습니다. 다음에 시간 될 때 좀 더 다듬어볼 예정입니다.

🔗 https://github.com/lufianlee/aws-vul-scanner

#AWS #Bedrock #Security #LLM #Claude

---

## 🧵 스레드 버전 (X / Threads 연속 트윗)

**1/**
Amazon Bedrock으로 AWS 취약점 스캐너를 만들어봤다.

룰 기반 도구(Prowler 등)가 못 보는 "자원 간 공격 체이닝"을 LLM으로 찾을 수 있을까?

결론부터: 가능하지만 비용과 속도가 걸림돌. 🧵

**2/**
구조는 단순하다.

1. boto3로 19개 서비스 자원 설정 JSON 수집
2. Claude Sonnet 4.6에 서비스별 배치로 던짐
3. findings 모아서 다시 "여기서 공격 경로 찾아봐" 2차 분석
4. CSV/JSON/HTML 리포트 + S3 업로드

6가지 표준(CIS/NIST/OWASP/CSA/WA/Offensive) 동시 적용.

**3/**
만들면서 부딪힌 문제들:

- IAM role 20개 배치 → 토큰 초과 ValidationException
- 서비스별 직렬 호출 중 → asyncio.gather로 병렬화
- Bedrock 일일 쿼터 → 리전 전환으로 우회
- Claude의 markdown fence JSON → 3단계 파서 필요

전부 다 엔지니어링이었다.

**4/**
의외의 발견: Amazon Resource Explorer.

Aggregator 인덱스 하나 만들어두면 쿼리 한 번으로 모든 리전의 모든 자원이 나온다. 내 계정 1000개 자원이 1초만에 뽑혔다.

AWS 인벤토리 수집하는 분들은 써보는 걸 추천.

**5/**
아쉬운 건 비결정성.

같은 IAM role 두 번 분석 → 한 번은 HIGH, 한 번은 MEDIUM.
심지어 finding 제목도 달라진다.

컴플라이언스 리포트 용도로는 치명적. "지난주에 있던 이슈가 왜 없어졌지?"에 답을 못 한다.

**6/**
그래도 공격 체이닝은 매력적이었다.

수백 개 findings를 던지면 "public S3 → Lambda 코드 탈취 → Lambda의 IAM role로 권한 상승" 같은 체인을 실제로 찾아낸다.

이건 룰 기반으로는 거의 불가능한 영역.

**7/**
비용 계산:

- 계정 하나 스캔에 500만~1000만 토큰
- Sonnet 4.6 기준 $5~15 per scan
- 매일 돌리면 월 $150~450 (중견 AWS 환경 하나 기준)

증분 스캔 없으면 경제성이 안 맞는다. 이게 다음 과제.

**8/**
결론:

작성했는데 토큰 사용량이 너무 많고 검색이 느려서 아직 본격적인 프로덕션 환경에는 무리다.

그래도 만드는 동안 고민 자체로 유의미한 시도였다.
LLM 보안 도구 상용화하려면 풀어야 할 문제가 많다는 걸 체감한 게 최고의 수확.

다음에 시간될 때 좀 더 다듬어볼 예정.

**9/**
소스: https://github.com/lufianlee/aws-vul-scanner

Python 3.11+, boto3, Pydantic, FastAPI, Typer, Amazon Bedrock.

혹시 비슷한 걸 만들고 계시거나 개선 아이디어 있으시면 이슈/PR 환영합니다 🙏

---

## 📱 짧은 캐주얼 버전 (친구/팔로워 대상)

AWS 취약점 스캐너 하나 만들었어요.

Amazon Bedrock에 Claude 붙여서 AWS 자원 설정 전부 분석시키고, 공격 체이닝까지 탐지하는 거.

근데 토큰값이 ㄷㄷ... 매일 돌리면 월 수십만원 나옴 🫠

프로덕션엔 아직 무리지만, 만드는 과정에서 LLM을 보안 도구로 쓴다는 게 어떤 건지 감 잡은 것만으로도 남는 게 있었음. 나중에 더 다듬어볼 예정.

👉 https://github.com/lufianlee/aws-vul-scanner
