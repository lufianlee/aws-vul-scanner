# AWS Vulnerability Scanner

Amazon Bedrock LLM 기반 AWS 환경 전체 자원 취약점 스캐너. AWS Organization 내 모든 계정, 모든 리전의 자원을 수집하고, Bedrock (Claude) 을 이용해 구성 취약점·공격 체이닝·offensive 공격 벡터를 분석합니다.

## 주요 기능

- **전체 자원 수집**: 19개 서비스 (IAM, S3, EC2, VPC, RDS, Lambda, CloudTrail, KMS, Secrets Manager, ECS, EKS, CloudFront, SNS, SQS, DynamoDB, ELB, Route53, API Gateway, GuardDuty)
- **AWS Organization 지원**: 개별 계정 모드 + Organization 모드 (assume role 기반 멤버 계정 순회)
- **Bedrock LLM 취약점 분석**: Claude Sonnet 4.6 기반, 6가지 보안 기준 적용
  - AWS Well-Architected Framework
  - OWASP Cloud-Native Security
  - CIS AWS Foundations Benchmark v3.0
  - NIST SP 800-53 Rev 5
  - CSA Cloud Controls Matrix v4
  - Offensive Security (MITRE ATT&CK Cloud, Pacu, CloudGoat)
- **결정론적 공격 경로 그래프 엔진** (신규): Bedrock 없이 오프라인으로 동작하는 PMapper/BloodHound 스타일 그래프 분석기. 수집된 구성만으로 **증명 가능한(provable)** 다단계 공격 체인을 산출합니다.
  - IAM 권한상승: Rhino Security Labs 21종 privesc 기법 (CreatePolicyVersion, PassRole→EC2/Lambda/ECS/CloudFormation/Glue/CodeBuild/SageMaker, AttachRolePolicy, UpdateAssumeRolePolicy 등) 인코딩. PassRole은 대상 role의 서비스 신뢰 관계까지 검증.
  - 네트워크 도달성: 인터넷(0.0.0.0/0 SG) → 퍼블릭 EC2(IMDSv1)/Lambda Function URL(NONE)/RDS Public → 내부 자원
  - 크로스 계정/신뢰 경로: role trust policy 기반 외부·와일드카드 principal 신뢰 (confused deputy) 탐지
  - 데이터 탈취 종착점: compute→IAM role→S3/Secrets/DynamoDB/KMS 실제 권한 평가
  - 각 홉마다 MITRE ATT&CK 매핑, confidence, blast radius, entry point 산출
- **공격 체이닝 (LLM)**: 결정론적 엔진을 보완하는 창의적 상관관계 분석. 두 결과는 중복 제거 후 병합.
- **출력 포맷**: CSV (계정별 자원 인벤토리), JSON, HTML 보고서, S3 업로드
- **두 가지 인터페이스**: FastAPI 웹 API + Typer CLI
- **필터링**: 리전, 서비스, 서비스:리소스타입 단위 include/exclude
- **동시성**: 모든 서비스 배치를 asyncio 병렬 실행

## 설치

```bash
python3.11+ -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## 사용법

### CLI

```bash
# 단일 계정 전체 자원 스캔
aws-vul-scanner scan run

# Organization 전체 스캔 (각 계정에 지정한 role 로 assume)
aws-vul-scanner scan run --mode organization --role-name OrganizationAccountAccessRole

# 특정 리전/서비스만
aws-vul-scanner scan run --regions ap-northeast-2,us-east-1 --services s3,iam,ec2

# 특정 서비스 / 리소스 타입 제외
aws-vul-scanner scan run --exclude-services iam,vpc
aws-vul-scanner scan run --exclude-resource-types iam:role,ec2:subnet

# S3 업로드
aws-vul-scanner scan run --s3 --s3-bucket my-scan-results

# 지원 서비스/리전/계정 조회
aws-vul-scanner list services
aws-vul-scanner list regions
aws-vul-scanner list accounts

# 결정론적 공격 경로 그래프 분석 (오프라인, AWS/Bedrock 불필요)
# 저장된 스캔 결과(findings.json 또는 리포트 디렉터리)에서 증명 가능한 공격 체인 산출
aws-vul-scanner graph analyze reports/<scan-id>
aws-vul-scanner graph analyze reports/<scan-id>/findings.json --min-severity HIGH
aws-vul-scanner graph analyze resources.json --no-steps

# 저장된 결과 재내보내기
aws-vul-scanner export csv   reports/<scan-id>
aws-vul-scanner export json  reports/<scan-id>
aws-vul-scanner export html  reports/<scan-id>
aws-vul-scanner export s3    reports/<scan-id> --bucket my-bucket
```

### FastAPI

```bash
uvicorn aws_vul_scanner.api.app:create_app --factory --port 8000
```

| Method | Path | 설명 |
|--------|------|------|
| POST | `/scans` | 스캔 시작 (body: mode, accounts, regions, services, exclude_services, exclude_resource_types, standards) |
| GET | `/scans/{scan_id}` | 스캔 상태 조회 |
| GET | `/resources/{scan_id}?service=&region=` | 자원 목록 |
| GET | `/findings/{scan_id}?severity=&standard=` | 취약점 목록 |
| GET | `/findings/{scan_id}/attack-chains` | 공격 체이닝 |
| POST | `/exports/{scan_id}/{csv\|json\|html\|s3}` | 결과 내보내기 |

### 환경 변수 (설정)

| 변수 | 기본값 | 설명 |
|------|--------|------|
| `AWS_PROFILE` | - | AWS 프로파일 이름 |
| `AWS_REGION` | `ap-northeast-2` | 기본 리전 |
| `SCANNER_MODE` | `single` | `single` 또는 `organization` |
| `SCANNER_ORG_ROLE_NAME` | `OrganizationAccountAccessRole` | Assume role 이름 |
| `SCANNER_BEDROCK_MODEL_ID` | `anthropic.claude-sonnet-4-20250514-v1:0` | Bedrock 모델 ID |
| `SCANNER_BEDROCK_REGION` | `us-east-1` | Bedrock 리전 |
| `SCANNER_S3_BUCKET` | - | 결과 업로드 버킷 |
| `SCANNER_S3_PREFIX` | `scans` | S3 prefix |
| `SCANNER_STANDARDS` | `well_architected,owasp,cis,nist,csa,offensive` | 보안 기준 |
| `SCANNER_EXCLUDE_SERVICES` | - | 제외할 서비스 (`iam,vpc`) |
| `SCANNER_EXCLUDE_RESOURCE_TYPES` | - | 제외할 리소스 타입 (`iam:role,ec2:subnet`) |
| `SCANNER_MAX_CONCURRENT_BEDROCK` | `10` | Bedrock 동시 요청 수 |
| `SCANNER_ENABLE_GRAPH_ENGINE` | `true` | 결정론적 공격 경로 그래프 엔진 (오프라인, 무료) |
| `SCANNER_ENABLE_LLM_CHAINS` | `true` | LLM 기반 공격 체이닝 (Bedrock) |
| `SCANNER_LOG_LEVEL` | `INFO` | 로그 레벨 |

## 출력 형식

```
reports/<scan-id>/
├── resources_<account-id>.csv     # 계정별 자원 인벤토리
├── findings.json                   # 전체 findings (Pydantic 스키마)
└── report.html                     # 시각화된 HTML 보고서
```

### Finding 스키마

```json
{
  "finding_id": "uuid",
  "resource_id": "arn:...",
  "account_id": "199103129564",
  "region": "us-east-1",
  "service": "s3",
  "severity": "CRITICAL|HIGH|MEDIUM|LOW|INFO",
  "title": "...",
  "description": "...",
  "standards": ["CIS 2.1.5", "NIST AC-3"],
  "recommendation": "...",
  "attack_vector": "...",
  "evidence": { ... }
}
```

### AttackChain 스키마

```json
{
  "chain_id": "uuid",
  "account_id": "199103129564",
  "title": "Internet → data exfiltration from db-creds",
  "severity": "CRITICAL",
  "description": "A 3-step attack path (...) results in reading sensitive data. ...",
  "steps": [
    {"order": 1, "service": "ec2", "resource_id": "i-app", "action": "network_reachable", "description": "Instance has public IP ... IMDSv1 enabled", "technique": "public-ip+open-sg", "mitre": "T1190"},
    {"order": 2, "service": "iam", "resource_id": "arn:aws:iam::...:role/AppRole", "action": "runs_as", "description": "EC2 instance runs with role AppRole", "technique": "instance-profile", "mitre": "T1078.004"},
    {"order": 3, "service": "secretsmanager", "resource_id": "arn:...:secret:db-creds", "action": "can_access_data", "description": "Principal is permitted secretsmanager:GetSecretValue", "technique": "secretsmanager:GetSecretValue", "mitre": "T1552"}
  ],
  "affected_resources": ["i-app", "arn:...:role/AppRole", "arn:...:secret:db-creds"],
  "mitigation": "...",

  "source": "deterministic",
  "confidence": 1.0,
  "fingerprint": "a1b2c3d4e5f6...",
  "entry_point": "Internet (0.0.0.0/0)",
  "objective": "data_exfiltration",
  "mitre_techniques": ["T1078.004", "T1190", "T1552"],
  "blast_radius": ["arn:...:secret:db-creds"]
}
```

`source` 는 `deterministic` (그래프 엔진, 증명 가능) 또는 `llm` (LLM 추론). `confidence` 는 0.0-1.0 이며, IAM Condition 등 미평가 요소가 있으면 낮아집니다.

## 아키텍처

```
┌─────────────────────────────────────────────────────────┐
│  CLI (Typer)              FastAPI                       │
└────────────┬──────────────────────┬─────────────────────┘
             │                      │
             ▼                      ▼
┌─────────────────────────────────────────────────────────┐
│                      Scanner                            │
│  1. SessionFactory (single / assume-role org)           │
│  2. Collectors (19 services, per-region)                │
│  3. ResourceAnalyzer (Bedrock concurrent batches)       │
│  4. AttackPathEngine (결정론적 그래프, 오프라인)         │
│  5. AttackChainAnalyzer (LLM 상관관계, 보완)            │
│  6. Exporters (CSV / JSON / HTML / S3)                  │
└─────────────────────────────────────────────────────────┘
             │
             ├──▶ AttackPathEngine (graph/, no external calls)
             │      builder → privesc → network → data_access → paths
             │      typed graph: principals/compute/data/network 노드,
             │      assume/runs-as/privesc/reachable/data-access 엣지
             │
             ├──▶ Amazon Bedrock (Claude Sonnet 4.6)
             │      - system prompt: base_analysis.j2
             │      - per-standard: well_architected, owasp, cis, nist, csa, offensive
             │      - attack_chain: attack_chain.j2
             │
             └──▶ AWS APIs (boto3, per account/region)
```

## 프로젝트 구조

```
src/aws_vul_scanner/
├── __init__.py                         # 패키지 버전
├── __main__.py                         # python -m 엔트리
├── config.py                           # Pydantic settings
├── models.py                           # Resource, Finding, AttackChain, ScanResult
├── exceptions.py                       # 커스텀 예외
├── scanner.py                          # 오케스트레이터
│
├── aws/
│   ├── session.py                      # single / org assume role
│   ├── organizations.py                # Organizations list_accounts
│   └── sts.py                          # AssumeRole
│
├── collectors/
│   ├── base.py                         # BaseCollector ABC
│   ├── __init__.py                     # registry
│   └── {iam,s3,ec2,vpc,rds,lambda_,cloudtrail,kms,secretsmanager,
│        ecs,eks,cloudfront,sns,sqs,dynamodb,elb,route53,apigateway,
│        guardduty}.py
│
├── analyzers/
│   ├── bedrock_client.py               # Bedrock invoke wrapper + retry
│   ├── analyzer.py                     # 배치 병렬 실행 + 필터
│   ├── attack_chain.py                 # LLM 공격 체이닝 (보완)
│   ├── prompt_templates.py             # Jinja2 프롬프트 로더
│   └── standards.py                    # 보안 기준 enum
│
├── graph/                              # 결정론적 공격 경로 엔진 (오프라인)
│   ├── engine.py                       # AttackPathEngine 오케스트레이터
│   ├── model.py                        # 타입 노드/엣지 그래프
│   ├── iam_policy.py                   # IAM 정책 평가 (deny>allow, 와일드카드)
│   ├── managed_policies.py             # AWS 관리형 정책 유효 statement 테이블
│   ├── permissions.py                  # principal 유효 권한 해석
│   ├── builder.py                      # 구조 엣지 (membership/assume/trust/runs-as)
│   ├── privesc.py                      # IAM 권한상승 기법 카탈로그
│   ├── network.py                      # 인터넷 도달성 분석
│   ├── data_access.py                  # 데이터 종착점 접근 분석
│   └── paths.py                        # 그래프 순회 → AttackChain
│
├── exporters/
│   ├── csv_exporter.py
│   ├── json_exporter.py
│   ├── html_exporter.py
│   └── s3_uploader.py
│
├── api/                                # FastAPI
│   ├── app.py                          # app factory
│   ├── schemas.py                      # 요청/응답 모델
│   ├── dependencies.py                 # DI
│   └── routers/
│       ├── scans.py
│       ├── resources.py
│       ├── findings.py
│       └── exports.py
│
├── cli/                                # Typer
│   ├── main.py
│   ├── scan_cmd.py
│   ├── export_cmd.py
│   ├── graph_cmd.py                    # 오프라인 그래프 분석 명령
│   └── list_cmd.py
│
└── utils/
    ├── logging.py                      # structlog
    ├── pagination.py                   # AWS paginator helper
    └── rate_limiter.py                 # asyncio Semaphore
```

## 필요한 IAM 권한

### 단일 계정 모드
대부분 서비스에 대한 `Describe*`, `Get*`, `List*` 권한. AWS 관리형 정책 `ReadOnlyAccess` 권장.

### Organization 모드
- 마스터 계정: `organizations:ListAccounts`, `sts:AssumeRole`
- 멤버 계정: `ReadOnlyAccess`를 가진 role (기본: `OrganizationAccountAccessRole`)

### Bedrock
`bedrock:InvokeModel` 권한 + 해당 리전의 Claude 모델 엑세스 활성화.

## 테스트

```bash
pytest tests/
```

89개 단위/통합 테스트. 그래프 엔진은 합성 픽스처 환경(CloudGoat 스타일 알려진 취약 구성)에 대해
실제 입력→기대 출력으로 검증합니다 (`tests/unit/graph/`): IAM 정책 평가, 권한상승 기법, 네트워크 도달성,
크로스 계정 신뢰, 데이터 탈취 경로, 그리고 안전한 구성에서 오탐이 없음(negative case)까지.

## 제한 사항

- **Bedrock 일일 토큰 쿼터**: 수백 개 자원 분석 시 `ThrottlingException` (Too many tokens per day) 발생 가능. 동시성을 낮추거나, 리전을 전환하거나 (us-west-2, us-east-2 등), 서비스/리소스 타입을 제외하세요.
- **대규모 환경**: IAM 역할이 수백 개인 경우 `--exclude-resource-types iam:role` 로 속도 최적화. AWS service-linked role은 기본 자동 제외.
- **Bedrock 모델 접근**: 사용하려는 리전에서 Anthropic Claude 모델 활성화가 필요합니다.

## 라이센스

MIT
