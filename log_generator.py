import json
import random
import uuid
from datetime import datetime, timedelta

ROLES = {
    "Developer": {
        "allowed_events": [
            ("s3.amazonaws.com", "GetObject", 0.35),
            ("s3.amazonaws.com", "PutObject", 0.25),
            ("lambda.amazonaws.com", "Invoke", 0.20),
            ("lambda.amazonaws.com", "CreateFunction", 0.05),
            ("lambda.amazonaws.com", "UpdateFunctionCode", 0.05),
            ("ec2.amazonaws.com", "DescribeInstances", 0.09),
            ("iam.amazonaws.com", "CreateUser", 0.005),
            ("billing.amazonaws.com", "ViewBilling", 0.005)
        ],
        "work_hours": (8, 20),
        "users": ["dev-ivan", "dev-dmitry", "dev-elena"]
    },
    "DevOpsEngineer": {
        "allowed_events": [
            ("ec2.amazonaws.com", "DescribeInstances", 0.20),
            ("ec2.amazonaws.com", "RunInstances", 0.15),
            ("ec2.amazonaws.com", "TerminateInstances", 0.10),
            ("ec2.amazonaws.com", "AuthorizeSecurityGroupIngress", 0.10),
            ("ec2.amazonaws.com", "CreateKeyPair", 0.05),
            ("s3.amazonaws.com", "CreateBucket", 0.10),
            ("s3.amazonaws.com", "DeleteBucket", 0.05),
            ("s3.amazonaws.com", "PutObject", 0.10),
            ("s3.amazonaws.com", "GetObject", 0.10),
            ("billing.amazonaws.com", "ModifyPaymentMethods", 0.05)
        ],
        "work_hours": (7, 23),
        "users": ["devops-alex", "devops-maxim"]
    },
    "DatabaseAdmin": {
        "allowed_events": [
            ("rds.amazonaws.com", "CreateDBSnapshot", 0.30),
            ("rds.amazonaws.com", "DeleteDBSnapshot", 0.20),
            ("rds.amazonaws.com", "ModifyDBSnapshotAttribute", 0.10),
            ("s3.amazonaws.com", "PutObject", 0.20),
            ("s3.amazonaws.com", "GetObject", 0.15),
            ("lambda.amazonaws.com", "CreateFunction", 0.05)
        ],
        "work_hours": (9, 19),
        "users": ["dba-marina", "dba-kirill"]
    },
    "BillingManager": {
        "allowed_events": [
            ("billing.amazonaws.com", "ViewBilling", 0.50),
            ("billing.amazonaws.com", "ModifyPaymentMethods", 0.10),
            ("s3.amazonaws.com", "GetObject", 0.35),
            ("ec2.amazonaws.com", "RunInstances", 0.05)
        ],
        "work_hours": (9, 18),
        "users": ["billing-sergey", "billing-olga"]
    },
    "SecurityAuditor": {
        "allowed_events": [
            ("ec2.amazonaws.com", "DescribeInstances", 0.30),
            ("s3.amazonaws.com", "GetObject", 0.30),
            ("iam.amazonaws.com", "ListUsers", 0.20),
            ("iam.amazonaws.com", "GetBucketPolicy", 0.15),
            ("s3.amazonaws.com", "DeleteBucket", 0.05)
        ],
        "work_hours": (10, 18),
        "users": ["auditor-anna"]
    }
}

USER_HOME_IPS = {
    "dev-ivan": "198.51.100.45",
    "dev-dmitry": "198.51.100.46",
    "dev-elena": "198.51.100.47",
    "devops-alex": "203.0.113.12",
    "devops-maxim": "203.0.113.13",
    "dba-marina": "192.0.2.55",
    "dba-kirill": "192.0.2.56",
    "billing-sergey": "198.51.100.80",
    "billing-olga": "198.51.100.81",
    "auditor-anna": "203.0.113.99"
}

USER_AGENTS = {
    "dev-ivan": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "dev-dmitry": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.0 Safari/605.1.15",
    "dev-elena": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/119.0",
    "devops-alex": "aws-cli/2.11.11 Python/3.11.3 Windows/10",
    "devops-maxim": "aws-cli/2.11.11 Python/3.11.3 Linux/5.15.0-generic",
    "dba-marina": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0",
    "dba-kirill": "pgAdmin-4.30/Windows",
    "billing-sergey": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "billing-olga": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "auditor-anna": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"
}

REGIONS = ["us-east-1", "us-west-2", "eu-west-1"]
ANOMALOUS_IP = "45.89.230.12"
ANOMALOUS_UA = "python-requests/2.31.0"

def make_event(username, role, source, event_name, time, ip, ua, region=None, error_code=None, error_msg=None, is_anomaly=False):
    """Формирует JSON лога в стиле CloudTrail"""
    if region is None:
        region = random.choice(REGIONS)

    if error_code is None:
        role_allowed_actions = [act[1] for act in ROLES[role]["allowed_events"]]
        normal_allowed = [act[1] for act in ROLES[role]["allowed_events"] if act[2] > 0.05]
        if event_name not in normal_allowed and random.random() < 0.8:
            error_code = "AccessDenied"
            error_msg = "User is not authorized to perform this action"

    return {
        "eventVersion": "1.08",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": f"AIDA-{username.upper()}",
            "arn": f"arn:aws:iam::123456789012:user/{username}",
            "accountId": "123456789012",
            "userName": username,
            "role": role
        },
        "eventTime": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": source,
        "eventName": event_name,
        "awsRegion": region,
        "sourceIPAddress": ip,
        "userAgent": ua,
        "errorCode": error_code,
        "errorMessage": error_msg,
        "requestParameters": {},
        "responseElements": {},
        "is_anomaly": is_anomaly
    }

def generate_normal_session(username, role, start_time):
    """Генерирует одну связную легитимную сессию пользователя"""
    session_events = []
    ip = USER_HOME_IPS[username]
    ua = USER_AGENTS[username]

    current_time = start_time
    session_events.append(make_event(username, role, "iam.amazonaws.com", "ConsoleLogin", current_time, ip, ua))

    session_len = random.randint(10, 40)

    allowed = ROLES[role]["allowed_events"]
    sources = [e[0] for e in allowed]
    names = [e[1] for e in allowed]
    weights = [e[2] for e in allowed]

    w_sum = sum(weights)
    weights = [w / w_sum for w in weights]

    for _ in range(session_len - 1):
        delta_seconds = int(random.expovariate(1.0 / 90.0))
        current_time += timedelta(seconds=delta_seconds)

        idx = random.choices(range(len(allowed)), weights=weights)[0]
        source, event_name = sources[idx], names[idx]

        session_events.append(make_event(username, role, source, event_name, current_time, ip, ua))

    return session_events

def inject_anomaly_1_developer(username, role, start_time):
    """Сценарий 1: Компрометация Developer (ночь, чужой IP, скачивание S3, бэкдор в Lambda)"""
    session_events = []
    current_time = start_time
    ip = USER_HOME_IPS[username]
    ua = USER_AGENTS[username]

    session_events.append(make_event(username, role, "iam.amazonaws.com", "ConsoleLogin", current_time, ip, ua, is_anomaly=False))

    for _ in range(4):
        current_time += timedelta(seconds=random.randint(30, 120))
        session_events.append(make_event(username, role, "s3.amazonaws.com", "GetObject", current_time, ip, ua, is_anomaly=False))

    current_time = datetime(current_time.year, current_time.month, current_time.day, 2, 15) + timedelta(days=1)

    att_ip = ANOMALOUS_IP
    att_ua = ANOMALOUS_UA

    session_events.append(make_event(username, role, "iam.amazonaws.com", "ConsoleLogin", current_time, att_ip, att_ua, is_anomaly=True))

    for _ in range(8):
        current_time += timedelta(seconds=random.randint(1, 3))
        session_events.append(make_event(username, role, "s3.amazonaws.com", "GetObject", current_time, att_ip, att_ua, is_anomaly=True))

    current_time += timedelta(seconds=15)
    session_events.append(make_event(username, role, "lambda.amazonaws.com", "UpdateFunctionCode", current_time, att_ip, att_ua, is_anomaly=True))

    current_time += timedelta(seconds=5)
    session_events.append(make_event(username, role, "lambda.amazonaws.com", "Invoke", current_time, att_ip, att_ua, is_anomaly=True))

    return session_events

def inject_anomaly_2_devops(username, role, start_time):
    """Сценарий 2: Захват DevOps (атака Cryptojacking, запуск кучи инстансов, открытие портов)"""
    session_events = []
    current_time = start_time
    ip = USER_HOME_IPS[username]
    ua = USER_AGENTS[username]

    session_events.append(make_event(username, role, "iam.amazonaws.com", "ConsoleLogin", current_time, ip, ua, is_anomaly=False))
    current_time += timedelta(seconds=60)
    session_events.append(make_event(username, role, "ec2.amazonaws.com", "DescribeInstances", current_time, ip, ua, is_anomaly=False))

    att_ip = ANOMALOUS_IP
    att_ua = ANOMALOUS_UA

    current_time += timedelta(seconds=10)
    session_events.append(make_event(username, role, "ec2.amazonaws.com", "AuthorizeSecurityGroupIngress", current_time, att_ip, att_ua, is_anomaly=True))

    current_time += timedelta(seconds=5)
    session_events.append(make_event(username, role, "ec2.amazonaws.com", "CreateKeyPair", current_time, att_ip, att_ua, is_anomaly=True))

    for _ in range(12):
        current_time += timedelta(seconds=random.randint(1, 4))
        session_events.append(make_event(username, role, "ec2.amazonaws.com", "RunInstances", current_time, att_ip, att_ua, region="ap-southeast-2", is_anomaly=True))

    return session_events

def inject_anomaly_3_billing(username, role, start_time):
    """Сценарий 3: Саботаж Billing Manager (повышение привилегий, попытки зайти в запрещенные зоны с кучей AccessDenied)"""
    session_events = []
    current_time = start_time
    ip = USER_HOME_IPS[username]
    ua = USER_AGENTS[username]

    current_time = datetime(current_time.year, current_time.month, current_time.day, 23, 45)

    att_ip = ANOMALOUS_IP

    session_events.append(make_event(username, role, "iam.amazonaws.com", "ConsoleLogin", current_time, att_ip, ua, is_anomaly=True))

    current_time += timedelta(seconds=30)
    session_events.append(make_event(username, role, "s3.amazonaws.com", "GetObject", current_time, att_ip, ua, error_code="AccessDenied", error_msg="Access Denied", is_anomaly=True))

    current_time += timedelta(seconds=20)
    session_events.append(make_event(username, role, "s3.amazonaws.com", "PutBucketPolicy", current_time, att_ip, ua, error_code="AccessDenied", error_msg="Access Denied", is_anomaly=True))

    current_time += timedelta(seconds=15)
    session_events.append(make_event(username, role, "ec2.amazonaws.com", "RunInstances", current_time, att_ip, ua, error_code="AccessDenied", error_msg="Access Denied", is_anomaly=True))

    current_time += timedelta(seconds=15)
    session_events.append(make_event(username, role, "s3.amazonaws.com", "DeleteBucket", current_time, att_ip, ua, error_code="AccessDenied", error_msg="Access Denied", is_anomaly=True))

    return session_events

def inject_anomaly_4_dba(username, role, start_time):
    """Сценарий 4: Кража БД (Бэкап-снапшот наружу, удаление следов)"""
    session_events = []
    current_time = start_time
    ip = USER_HOME_IPS[username]
    ua = USER_AGENTS[username]

    session_events.append(make_event(username, role, "iam.amazonaws.com", "ConsoleLogin", current_time, ip, ua, is_anomaly=False))

    att_ip = ANOMALOUS_IP

    current_time += timedelta(seconds=45)
    session_events.append(make_event(username, role, "rds.amazonaws.com", "CreateDBSnapshot", current_time, att_ip, ua, is_anomaly=True))

    current_time += timedelta(seconds=30)
    session_events.append(make_event(username, role, "rds.amazonaws.com", "ModifyDBSnapshotAttribute", current_time, att_ip, ua, is_anomaly=True))

    current_time += timedelta(seconds=60)
    session_events.append(make_event(username, role, "rds.amazonaws.com", "DeleteDBSnapshot", current_time, att_ip, ua, is_anomaly=True))

    return session_events

def generate_dataset(num_sessions=1500, include_anomalies=False):
    """Генерирует набор последовательностей событий"""
    all_logs = []
    start_date = datetime(2026, 5, 1, 9, 0, 0)

    for i in range(num_sessions):
        role = random.choice(list(ROLES.keys()))
        username = random.choice(ROLES[role]["users"])

        work_start, work_end = ROLES[role]["work_hours"]
        session_day = start_date + timedelta(days=random.randint(0, 25))

        if random.random() < 0.95:
            hour = random.randint(work_start, work_end - 1)
        else:
            off_hours = list(range(0, work_start)) + list(range(work_end, 24))
            hour = random.choice(off_hours)

        minute = random.randint(0, 59)
        session_start = datetime(session_day.year, session_day.month, session_day.day, hour, minute)

        if include_anomalies and random.random() < 0.10:
            anomaly_type = random.choice([1, 2, 3, 4])
            if anomaly_type == 1:
                session_events = inject_anomaly_1_developer("dev-ivan", "Developer", session_start)
            elif anomaly_type == 2:
                session_events = inject_anomaly_2_devops("devops-alex", "DevOpsEngineer", session_start)
            elif anomaly_type == 3:
                session_events = inject_anomaly_3_billing("billing-sergey", "BillingManager", session_start)
            else:
                session_events = inject_anomaly_4_dba("dba-marina", "DatabaseAdmin", session_start)
        else:
            session_events = generate_normal_session(username, role, session_start)

        all_logs.extend(session_events)

    all_logs.sort(key=lambda x: x["eventTime"])
    return all_logs

if __name__ == "__main__":
    print("Генерация обучающего набора (только легитимные сессии)...")
    train_logs = generate_dataset(num_sessions=1800, include_anomalies=False)

    print("Генерация тестового набора (норма + аномалии)...")
    test_logs = generate_dataset(num_sessions=500, include_anomalies=True)

    with open("train_logs.json", "w", encoding="utf-8") as f:
        json.dump(train_logs, f, indent=2, ensure_ascii=False)

    with open("test_logs.json", "w", encoding="utf-8") as f:
        json.dump(test_logs, f, indent=2, ensure_ascii=False)

    print(f"Сгенерировано событий для обучения: {len(train_logs)}")
    print(f"Сгенерировано событий для тестирования: {len(test_logs)}")
    print("Сохранено в train_logs.json и test_logs.json")
