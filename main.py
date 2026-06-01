import json
import os
import random
import uuid
from datetime import datetime, timedelta
import numpy as np
import torch
import torch.nn as nn
import jwt
from fastapi import FastAPI, Depends, HTTPException, status, Header, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy import create_engine, Column, Integer, String, Boolean, Float, DateTime, Text, ForeignKey
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship

from train import LSTMAutoencoder, calculate_time_features
from email_notifier import send_incident_email
from log_generator import USER_HOME_IPS, ANOMALOUS_IP, USER_AGENTS

DATABASE_URL = "sqlite:///./cloudtrail_simulator.db"
SECRET_KEY = "super-secret-security-key-for-jwt"
ALGORITHM = "HS256"

Base = declarative_base()
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    password = Column(String)
    role = Column(String)
    is_banned = Column(Boolean, default=False)

class CloudTrailLog(Base):
    __tablename__ = "cloudtrail_logs"
    id = Column(Integer, primary_key=True, index=True)
    event_time = Column(String)
    event_source = Column(String)
    event_name = Column(String)
    username = Column(String)
    role = Column(String)
    region = Column(String)
    ip_address = Column(String)
    user_agent = Column(String)
    error_code = Column(String, nullable=True)
    error_message = Column(String, nullable=True)
    is_anomaly = Column(Boolean, default=False)

    request_params = Column(Text, default="{}")

class Incident(Base):
    __tablename__ = "incidents"
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    username = Column(String)
    role = Column(String)
    ip_address = Column(String)
    anomaly_score = Column(Float)
    trigger_event = Column(String)
    reconstruction_errors = Column(Text)
    report_md = Column(Text)
    is_resolved = Column(Boolean, default=False)

class S3Bucket(Base):
    __tablename__ = "s3_buckets"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True)
    owner = Column(String)
    is_public = Column(Boolean, default=False)

class S3Object(Base):
    __tablename__ = "s3_objects"
    id = Column(Integer, primary_key=True, index=True)
    bucket_name = Column(String)
    key = Column(String)
    content = Column(Text)
    size = Column(Integer)
    last_modified = Column(String)

class EC2Instance(Base):
    __tablename__ = "ec2_instances"
    id = Column(Integer, primary_key=True, index=True)
    instance_id = Column(String, unique=True)
    type = Column(String)
    state = Column(String)
    region = Column(String)
    ip_address = Column(String)
    security_groups = Column(String)

class LambdaFunction(Base):
    __tablename__ = "lambda_functions"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True)
    code = Column(Text)
    role = Column(String)

Base.metadata.create_all(bind=engine)

def init_db_data():
    db = SessionLocal()
    try:
        if db.query(User).count() == 0:
            default_users = [
                User(username="dev-ivan", password="dev123", role="Developer", is_banned=False),
                User(username="dev-dmitry", password="dev123", role="Developer", is_banned=False),
                User(username="devops-alex", password="devops123", role="DevOpsEngineer", is_banned=False),
                User(username="dba-marina", password="dba123", role="DatabaseAdmin", is_banned=False),
                User(username="billing-sergey", password="billing123", role="BillingManager", is_banned=False),
                User(username="auditor-anna", password="audit123", role="SecurityAuditor", is_banned=False),
                User(username="admin", password="admin123", role="Admin", is_banned=False)
            ]
            db.add_all(default_users)

            buckets = [
                S3Bucket(name="company-source-code", owner="devops-alex", is_public=False),
                S3Bucket(name="financial-billing-reports-2026", owner="billing-sergey", is_public=False)
            ]
            db.add_all(buckets)

            objects = [
                S3Object(bucket_name="company-source-code", key="main.py", content="import os\nprint('Production Code')", size=35, last_modified="2026-05-27T10:00:00Z"),
                S3Object(bucket_name="financial-billing-reports-2026", key="q1_report.csv", content="Month,Revenue,Profit\nJan,100000,45000", size=42, last_modified="2026-05-27T10:00:00Z")
            ]
            db.add_all(objects)

            instances = [
                EC2Instance(instance_id="i-0abcd1234ef56789a", type="t3.medium", state="running", region="us-east-1", ip_address="10.0.1.45", security_groups="80,443"),
                EC2Instance(instance_id="i-0987654321fedcba0", type="m5.xlarge", state="running", region="eu-west-1", ip_address="10.2.1.80", security_groups="22")
            ]
            db.add_all(instances)

            if os.path.exists("train_logs.json"):
                with open("train_logs.json", "r", encoding="utf-8") as f:
                    hist_logs = json.load(f)
                db_logs = []
                for entry in hist_logs[:3000]:
                    db_logs.append(CloudTrailLog(
                        event_time=entry["eventTime"],
                        event_source=entry["eventSource"],
                        event_name=entry["eventName"],
                        username=entry["userIdentity"]["userName"],
                        role=entry["userIdentity"]["role"],
                        region=entry["awsRegion"],
                        ip_address=entry["sourceIPAddress"],
                        user_agent=entry["userAgent"],
                        error_code=entry.get("errorCode"),
                        error_message=entry.get("errorMessage"),
                        request_params=json.dumps(entry.get("requestParameters", {})),
                        is_anomaly=entry.get("is_anomaly", False)
                    ))
                db.add_all(db_logs)

            db.commit()
            print("[Database] Дефолтные пользователи, ресурсы и история логов добавлены.")
    finally:
        db.close()

init_db_data()

print("[Model] Загрузка конфигурации модели...")
with open("model_config.json", "r", encoding="utf-8") as f:
    model_config = json.load(f)

vocabs = model_config["vocabs"]
max_time_diff = model_config["max_time_diff"]
threshold = model_config["threshold"]
seq_len = model_config["seq_len"]
hidden_dim = model_config["hidden_dim"]
vocab_sizes = model_config["vocab_sizes"]
embed_dims = model_config["embed_dims"]

model = LSTMAutoencoder(vocab_sizes, embed_dims, hidden_dim, seq_len)
if os.path.exists("best_model.pth"):
    model.load_state_dict(torch.load("best_model.pth", map_location=torch.device('cpu')))
    model.eval()
    print("[Model] Веса модели успешно загружены из best_model.pth.")
else:
    print("[Model] Ошибка: Веса модели best_model.pth не найдены!")

app = FastAPI(title="LogSequence-Guard Security API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def record_cloudtrail_log(db, username, role, source, event_name, region, ip, ua, error_code=None, error_msg=None, request_params={}):
    """Записывает событие в базу логов CloudTrail и запускает фоновый анализ"""
    log_entry = CloudTrailLog(
        event_time=datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        event_source=source,
        event_name=event_name,
        username=username,
        role=role,
        region=region,
        ip_address=ip,
        user_agent=ua,
        error_code=error_code,
        error_message=error_msg,
        request_params=json.dumps(request_params),
        is_anomaly=False
    )
    db.add(log_entry)
    db.commit()
    db.refresh(log_entry)
    return log_entry

def run_anomaly_detection(username, user_role, db: SessionLocal):
    """Считывает последние 15 событий пользователя и анализирует LSTM моделью"""

    logs = db.query(CloudTrailLog).filter(CloudTrailLog.username == username).order_by(CloudTrailLog.id.desc()).limit(seq_len).all()

    logs = logs[::-1]

    if not logs:
        return

    processed = []
    prev_time = None

    for log in logs:
        curr_time = datetime.strptime(log.event_time, "%Y-%m-%dT%H:%M:%SZ")
        time_diff = 0.0 if prev_time is None else (curr_time - prev_time).total_seconds()
        prev_time = curr_time

        home_ip = USER_HOME_IPS.get(username, "")
        if log.ip_address == home_ip:
            ip_cat = "home"
        elif log.ip_address == ANOMALOUS_IP:
            ip_cat = "malicious"
        else:
            ip_cat = "other"

        sin_t, cos_t = calculate_time_features(curr_time)
        access_denied = 1.0 if log.error_code == "AccessDenied" else 0.0

        ev_name_idx = vocabs["eventName"].get(log.event_name, vocabs["eventName"]["<UNK>"])
        ev_source_idx = vocabs["eventSource"].get(log.event_source, vocabs["eventSource"]["<UNK>"])
        region_idx = vocabs["awsRegion"].get(log.region, vocabs["awsRegion"]["<UNK>"])
        role_idx = vocabs["role"].get(user_role, vocabs["role"]["<UNK>"])
        ip_cat_idx = vocabs["IP_Category"].get(ip_cat, vocabs["IP_Category"]["other"])

        log_td = np.log1p(time_diff)
        time_diff_scaled = float(log_td / max_time_diff) if max_time_diff > 0 else 0.0

        processed.append({
            "eventName": ev_name_idx,
            "eventSource": ev_source_idx,
            "awsRegion": region_idx,
            "role": role_idx,
            "IP_Category": ip_cat_idx,
            "time_sin": sin_t,
            "time_cos": cos_t,
            "time_diff_scaled": time_diff_scaled,
            "access_denied": access_denied,
            "raw_log_id": log.id
        })

    pad_size = seq_len - len(processed)
    padded = []
    for _ in range(pad_size):
        padded.append({
            "eventName": 0, "eventSource": 0, "awsRegion": 0, "role": 0, "IP_Category": 0,
            "time_sin": 0.0, "time_cos": 0.0, "time_diff_scaled": 0.0, "access_denied": 0.0,
            "raw_log_id": None
        })
    padded.extend(processed)

    cat_tensors = {
        "eventName": torch.tensor([e["eventName"] for e in padded], dtype=torch.long).unsqueeze(0),
        "eventSource": torch.tensor([e["eventSource"] for e in padded], dtype=torch.long).unsqueeze(0),
        "awsRegion": torch.tensor([e["awsRegion"] for e in padded], dtype=torch.long).unsqueeze(0),
        "role": torch.tensor([e["role"] for e in padded], dtype=torch.long).unsqueeze(0),
        "IP_Category": torch.tensor([e["IP_Category"] for e in padded], dtype=torch.long).unsqueeze(0),
    }

    num_tensor = torch.tensor([[
        [e["time_sin"], e["time_cos"], e["time_diff_scaled"], e["access_denied"]]
        for e in padded
    ]], dtype=torch.float32)

    with torch.no_grad():
        pred = model(cat_tensors, num_tensor)
        pred_event, pred_source, pred_region, pred_ip, pred_num = pred

        criterion_ce = nn.CrossEntropyLoss(reduction='none')
        criterion_mse = nn.MSELoss(reduction='none')

        loss_event = criterion_ce(pred_event.transpose(1, 2), cat_tensors["eventName"])
        loss_source = criterion_ce(pred_source.transpose(1, 2), cat_tensors["eventSource"])
        loss_region = criterion_ce(pred_region.transpose(1, 2), cat_tensors["awsRegion"])
        loss_ip = criterion_ce(pred_ip.transpose(1, 2), cat_tensors["IP_Category"])

        loss_num = criterion_mse(pred_num, num_tensor)
        loss_num_sum = loss_num.sum(dim=-1)

        loss_steps = loss_event + loss_source + loss_region + loss_ip + loss_num_sum
        loss_steps_np = loss_steps[0].cpu().numpy().tolist()

        anomaly_score = float(np.mean(loss_steps_np))

        if anomaly_score > threshold:

            trigger_log = logs[-1]

            existing = db.query(Incident).filter(Incident.username == username, Incident.trigger_event == trigger_log.event_name).order_by(Incident.id.desc()).first()
            if existing and (datetime.utcnow() - existing.timestamp).total_seconds() < 60:

                return

            for step in processed:
                if step["raw_log_id"]:
                    log_db = db.query(CloudTrailLog).get(step["raw_log_id"])
                    if log_db:
                        log_db.is_anomaly = True
            db.commit()

            last_step_idx = -1
            le = float(loss_event[0, last_step_idx].item())
            ls = float(loss_source[0, last_step_idx].item())
            lr = float(loss_region[0, last_step_idx].item())
            lip = float(loss_ip[0, last_step_idx].item())
            lnum_arr = loss_num[0, last_step_idx].cpu().numpy()

            report_md = f"""### Security Incident Report
**User Identity:** {username} (Role: {user_role})
**Source IP:** {trigger_log.ip_address}
**Timestamp:** {trigger_log.event_time}
**Trigger Event:** `{trigger_log.event_source}` : `{trigger_log.event_name}`

#### Anomaly Scoring (XAI Analysis)
*   **Total Sequence Anomaly Score:** {anomaly_score:.4f} (Threshold: {threshold:.4f})
*   **Trigger Event Anomaly breakdown:**
    *   *Sequence Transition Error (eventName):* {le:.4f}
    *   *Service source mismatch (eventSource):* {ls:.4f}
    *   *AWS Region mismatch:* {lr:.4f}
    *   *Network IP Context anomaly:* {lip:.4f}
    *   *Working hours & temporal mismatch:* {float(lnum_arr[0]**2 + lnum_arr[1]**2):.4f}
    *   *Access Denial / Privilege probing:* {float(lnum_arr[3]**2):.4f}

#### Last 5 user actions:
"""
            for l in logs[-5:]:
                report_md += f"- `{l.event_time}` | `{l.event_name}` | Source: `{l.event_source}` | Status: `{'AccessDenied' if l.error_code else 'Success'}`\n"

            report_md += """
#### Recommended Remediation Steps:
1. Temporarily disable IAM Access Keys and rotate credentials for user.
2. Terminate any active AWS console sessions for this user.
3. Check and audit S3 policy changes or EC2 instances launched during the anomaly time.
"""

            incident = Incident(
                username=username,
                role=user_role,
                ip_address=trigger_log.ip_address,
                anomaly_score=anomaly_score,
                trigger_event=trigger_log.event_name,
                reconstruction_errors=json.dumps(loss_steps_np),
                report_md=report_md,
                is_resolved=False
            )
            db.add(incident)
            db.commit()
            db.refresh(incident)

            send_incident_email(
                incident_id=incident.id,
                username=username,
                role=user_role,
                score=anomaly_score,
                threshold=threshold,
                report_md=report_md,
                trigger_event=f"{trigger_log.event_source}:{trigger_log.event_name}"
            )

ROLE_POLICIES = {
    "Developer": ["GetObject", "PutObject", "Invoke", "CreateFunction", "UpdateFunctionCode", "DescribeInstances", "ConsoleLogin"],
    "DevOpsEngineer": ["DescribeInstances", "RunInstances", "TerminateInstances", "AuthorizeSecurityGroupIngress", "CreateKeyPair", "CreateBucket", "DeleteBucket", "PutObject", "GetObject", "ConsoleLogin"],
    "DatabaseAdmin": ["CreateDBSnapshot", "DeleteDBSnapshot", "ModifyDBSnapshotAttribute", "PutObject", "GetObject", "ConsoleLogin"],
    "BillingManager": ["ViewBilling", "ModifyPaymentMethods", "GetObject", "ConsoleLogin"],
    "SecurityAuditor": ["DescribeInstances", "GetObject", "ListUsers", "GetBucketPolicy", "ConsoleLogin"],
    "Admin": ["*"]
}

def verify_rbac(username: str, role: str, event_name: str):
    """Проверяет права роли на выполнение действия"""
    allowed_actions = ROLE_POLICIES.get(role, [])
    if "*" in allowed_actions or event_name in allowed_actions:
        return True
    return False

class LoginRequest(BaseModel):
    username: str
    password: str

@app.post("/api/login")
def login(req: LoginRequest, db: SessionLocal = Depends(get_db)):
    user = db.query(User).filter(User.username == req.username, User.password == req.password).first()
    if not user:
        raise HTTPException(status_code=401, detail="Неверные учетные данные")

    if user.is_banned:
        raise HTTPException(
            status_code=403,
            detail="Вы были заблокированы администратором из-за аномальной активности. Пожалуйста, обратитесь к администратору."
        )

    token_data = {"sub": user.username, "role": user.role}
    token = jwt.encode(token_data, SECRET_KEY, algorithm=ALGORITHM)

    ip = USER_HOME_IPS.get(user.username, "127.0.0.1")
    ua = USER_AGENTS.get(user.username, "Mozilla/5.0")
    record_cloudtrail_log(db, user.username, user.role, "iam.amazonaws.com", "ConsoleLogin", "us-east-1", ip, ua)

    return {"token": token, "username": user.username, "role": user.role}

def get_current_user_info(authorization: str = Header(...), db: SessionLocal = Depends(get_db)):
    try:
        token = authorization.split(" ")[1]
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        role = payload.get("role")
        return username, role
    except Exception:
        raise HTTPException(status_code=401, detail="Невалидный токен авторизации")

def execute_aws_action(username: str, role: str, source: str, event_name: str, region: str, ip: str, ua: str, req_params: dict, db: SessionLocal, action_func):
    """Выполняет проверку прав, пишет логи CloudTrail и запускает детекцию"""
    if not verify_rbac(username, role, event_name):

        record_cloudtrail_log(
            db, username, role, source, event_name, region, ip, ua,
            error_code="AccessDenied", error_msg="User is not authorized to perform this action",
            request_params=req_params
        )

        run_anomaly_detection(username, role, db)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access Denied")

    try:

        res = action_func()
        record_cloudtrail_log(db, username, role, source, event_name, region, ip, ua, request_params=req_params)
        db.commit()

        run_anomaly_detection(username, role, db)
        return res
    except Exception as e:
        record_cloudtrail_log(db, username, role, source, event_name, region, ip, ua, error_code="InternalError", error_msg=str(e), request_params=req_params)
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/aws/resources")
def get_resources(db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info)):
    username, role = user_info

    buckets = db.query(S3Bucket).all()
    objects = db.query(S3Object).all()
    instances = db.query(EC2Instance).all()
    lambdas = db.query(LambdaFunction).all()

    ip = USER_HOME_IPS.get(username, "127.0.0.1")
    ua = USER_AGENTS.get(username, "Mozilla/5.0")

    record_cloudtrail_log(db, username, role, "ec2.amazonaws.com", "DescribeInstances", "us-east-1", ip, ua)

    return {
        "buckets": [{"name": b.name, "owner": b.owner, "is_public": b.is_public} for b in buckets],
        "objects": [{"bucket": o.bucket_name, "key": o.key, "size": o.size} for o in objects],
        "instances": [{"instance_id": i.instance_id, "type": i.type, "state": i.state, "region": i.region} for i in instances],
        "lambdas": [{"name": l.name, "role": l.role} for l in lambdas]
    }

class S3BucketCreate(BaseModel):
    name: str

@app.post("/api/aws/s3/create-bucket")
def create_bucket(req: S3BucketCreate, db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info), x_custom_ip: str = Header(None)):
    username, role = user_info
    ip = x_custom_ip or USER_HOME_IPS.get(username, "127.0.0.1")
    ua = USER_AGENTS.get(username, "Mozilla/5.0")

    def action():

        new_b = S3Bucket(name=req.name, owner=username)
        db.add(new_b)
        return {"message": f"Bucket {req.name} created successfully"}

    return execute_aws_action(username, role, "s3.amazonaws.com", "CreateBucket", "us-east-1", ip, ua, {"bucketName": req.name}, db, action)

class S3ObjectPut(BaseModel):
    bucket: str
    key: str
    content: str

@app.post("/api/aws/s3/put-object")
def put_object(req: S3ObjectPut, db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info), x_custom_ip: str = Header(None)):
    username, role = user_info
    ip = x_custom_ip or USER_HOME_IPS.get(username, "127.0.0.1")
    ua = USER_AGENTS.get(username, "Mozilla/5.0")

    def action():

        existing = db.query(S3Object).filter(S3Object.bucket_name == req.bucket, S3Object.key == req.key).first()
        if existing:
            existing.content = req.content
            existing.size = len(req.content)
            existing.last_modified = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
        else:
            new_obj = S3Object(bucket_name=req.bucket, key=req.key, content=req.content, size=len(req.content), last_modified=datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"))
            db.add(new_obj)
        return {"message": f"Object {req.key} uploaded to bucket {req.bucket}"}

    return execute_aws_action(username, role, "s3.amazonaws.com", "PutObject", "us-east-1", ip, ua, {"bucketName": req.bucket, "key": req.key}, db, action)

@app.get("/api/aws/s3/get-object")
def get_object(bucket: str, key: str, db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info), x_custom_ip: str = Header(None)):
    username, role = user_info
    ip = x_custom_ip or USER_HOME_IPS.get(username, "127.0.0.1")
    ua = USER_AGENTS.get(username, "Mozilla/5.0")

    def action():
        obj = db.query(S3Object).filter(S3Object.bucket_name == bucket, S3Object.key == key).first()
        if not obj:
            raise HTTPException(status_code=404, detail="Object not found")
        return {"bucket": bucket, "key": key, "content": obj.content}

    return execute_aws_action(username, role, "s3.amazonaws.com", "GetObject", "us-east-1", ip, ua, {"bucketName": bucket, "key": key}, db, action)

class S3BucketPolicy(BaseModel):
    bucket: str
    policy: str

@app.post("/api/aws/s3/put-bucket-policy")
def put_bucket_policy(req: S3BucketPolicy, db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info), x_custom_ip: str = Header(None)):
    username, role = user_info
    ip = x_custom_ip or USER_HOME_IPS.get(username, "127.0.0.1")
    ua = USER_AGENTS.get(username, "Mozilla/5.0")

    def action():
        bucket = db.query(S3Bucket).filter(S3Bucket.name == req.bucket).first()
        if not bucket:
            raise HTTPException(status_code=404, detail="Bucket not found")
        bucket.is_public = (req.policy == "public")
        return {"message": f"Bucket policy updated for {req.bucket}"}

    return execute_aws_action(username, role, "s3.amazonaws.com", "PutBucketPolicy", "us-east-1", ip, ua, {"bucketName": req.bucket, "policy": req.policy}, db, action)

@app.delete("/api/aws/s3/delete-bucket")
def delete_bucket(bucket_name: str, db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info), x_custom_ip: str = Header(None)):
    username, role = user_info
    ip = x_custom_ip or USER_HOME_IPS.get(username, "127.0.0.1")
    ua = USER_AGENTS.get(username, "Mozilla/5.0")

    def action():
        bucket = db.query(S3Bucket).filter(S3Bucket.name == bucket_name).first()
        if not bucket:
            raise HTTPException(status_code=404, detail="Bucket not found")
        db.delete(bucket)

        db.query(S3Object).filter(S3Object.bucket_name == bucket_name).delete()
        return {"message": f"Bucket {bucket_name} deleted successfully"}

    return execute_aws_action(username, role, "s3.amazonaws.com", "DeleteBucket", "us-east-1", ip, ua, {"bucketName": bucket_name}, db, action)

class EC2Run(BaseModel):
    instance_type: str
    region: str

@app.post("/api/aws/ec2/run-instances")
def run_instances(req: EC2Run, db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info), x_custom_ip: str = Header(None)):
    username, role = user_info
    ip = x_custom_ip or USER_HOME_IPS.get(username, "127.0.0.1")
    ua = USER_AGENTS.get(username, "Mozilla/5.0")

    def action():
        inst_id = f"i-{uuid.uuid4().hex[:17]}"
        new_inst = EC2Instance(instance_id=inst_id, type=req.instance_type, state="running", region=req.region, ip_address=f"10.{random.randint(0,254)}.{random.randint(0,254)}.{random.randint(1,254)}", security_groups="22")
        db.add(new_inst)
        return {"instance_id": inst_id, "state": "running"}

    return execute_aws_action(username, role, "ec2.amazonaws.com", "RunInstances", req.region, ip, ua, {"instanceType": req.instance_type}, db, action)

class EC2Terminate(BaseModel):
    instance_id: str

@app.post("/api/aws/ec2/terminate-instances")
def terminate_instances(req: EC2Terminate, db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info), x_custom_ip: str = Header(None)):
    username, role = user_info
    ip = x_custom_ip or USER_HOME_IPS.get(username, "127.0.0.1")
    ua = USER_AGENTS.get(username, "Mozilla/5.0")

    def action():
        inst = db.query(EC2Instance).filter(EC2Instance.instance_id == req.instance_id).first()
        if not inst:
            raise HTTPException(status_code=404, detail="Instance not found")
        inst.state = "terminated"
        return {"instance_id": req.instance_id, "state": "terminated"}

    return execute_aws_action(username, role, "ec2.amazonaws.com", "TerminateInstances", "us-east-1", ip, ua, {"instanceId": req.instance_id}, db, action)

class EC2SgIngress(BaseModel):
    ports: str

@app.post("/api/aws/ec2/authorize-sg-ingress")
def authorize_sg_ingress(req: EC2SgIngress, db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info), x_custom_ip: str = Header(None)):
    username, role = user_info
    ip = x_custom_ip or USER_HOME_IPS.get(username, "127.0.0.1")
    ua = USER_AGENTS.get(username, "Mozilla/5.0")

    def action():

        return {"message": f"Ports {req.ports} authorized for Security Group"}

    return execute_aws_action(username, role, "ec2.amazonaws.com", "AuthorizeSecurityGroupIngress", "us-east-1", ip, ua, {"ports": req.ports}, db, action)

@app.post("/api/aws/ec2/create-key-pair")
def create_key_pair(db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info), x_custom_ip: str = Header(None)):
    username, role = user_info
    ip = x_custom_ip or USER_HOME_IPS.get(username, "127.0.0.1")
    ua = USER_AGENTS.get(username, "Mozilla/5.0")

    def action():
        return {"keyName": f"key-{random.randint(1000,9999)}", "keyMaterial": "ssh-rsa MIIE..."}

    return execute_aws_action(username, role, "ec2.amazonaws.com", "CreateKeyPair", "us-east-1", ip, ua, {}, db, action)

class LambdaCreate(BaseModel):
    name: str
    code: str

@app.post("/api/aws/lambda/create-function")
def create_function(req: LambdaCreate, db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info), x_custom_ip: str = Header(None)):
    username, role = user_info
    ip = x_custom_ip or USER_HOME_IPS.get(username, "127.0.0.1")
    ua = USER_AGENTS.get(username, "Mozilla/5.0")

    def action():
        new_l = LambdaFunction(name=req.name, code=req.code, role=role)
        db.add(new_l)
        return {"name": req.name, "status": "Active"}

    return execute_aws_action(username, role, "lambda.amazonaws.com", "CreateFunction", "us-east-1", ip, ua, {"functionName": req.name}, db, action)

class LambdaUpdate(BaseModel):
    name: str
    code: str

@app.post("/api/aws/lambda/update-function-code")
def update_function_code(req: LambdaUpdate, db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info), x_custom_ip: str = Header(None)):
    username, role = user_info
    ip = x_custom_ip or USER_HOME_IPS.get(username, "127.0.0.1")
    ua = USER_AGENTS.get(username, "Mozilla/5.0")

    def action():
        func = db.query(LambdaFunction).filter(LambdaFunction.name == req.name).first()
        if not func:

            func = LambdaFunction(name=req.name, code=req.code, role="AdminExecution")
            db.add(func)
        else:
            func.code = req.code
        return {"name": req.name, "status": "Updated"}

    return execute_aws_action(username, role, "lambda.amazonaws.com", "UpdateFunctionCode", "us-east-1", ip, ua, {"functionName": req.name}, db, action)

class LambdaInvoke(BaseModel):
    name: str

@app.post("/api/aws/lambda/invoke")
def invoke_function(req: LambdaInvoke, db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info), x_custom_ip: str = Header(None)):
    username, role = user_info
    ip = x_custom_ip or USER_HOME_IPS.get(username, "127.0.0.1")
    ua = USER_AGENTS.get(username, "Mozilla/5.0")

    def action():
        return {"statusCode": 200, "payload": "Success execution of Lambda"}

    return execute_aws_action(username, role, "lambda.amazonaws.com", "Invoke", "us-east-1", ip, ua, {"functionName": req.name}, db, action)

@app.post("/api/aws/rds/create-snapshot")
def create_rds_snapshot(db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info), x_custom_ip: str = Header(None)):
    username, role = user_info
    ip = x_custom_ip or USER_HOME_IPS.get(username, "127.0.0.1")
    ua = USER_AGENTS.get(username, "Mozilla/5.0")

    def action():
        return {"snapshotId": f"rds-snapshot-{random.randint(100,999)}", "status": "creating"}

    return execute_aws_action(username, role, "rds.amazonaws.com", "CreateDBSnapshot", "us-east-1", ip, ua, {}, db, action)

@app.post("/api/aws/rds/modify-snapshot-attr")
def modify_rds_snapshot_attr(db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info), x_custom_ip: str = Header(None)):
    username, role = user_info
    ip = x_custom_ip or USER_HOME_IPS.get(username, "127.0.0.1")
    ua = USER_AGENTS.get(username, "Mozilla/5.0")

    def action():
        return {"message": "DBSnapshot attributes modified. Sharing is enabled."}

    return execute_aws_action(username, role, "rds.amazonaws.com", "ModifyDBSnapshotAttribute", "us-east-1", ip, ua, {}, db, action)

@app.post("/api/aws/rds/delete-snapshot")
def delete_rds_snapshot(db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info), x_custom_ip: str = Header(None)):
    username, role = user_info
    ip = x_custom_ip or USER_HOME_IPS.get(username, "127.0.0.1")
    ua = USER_AGENTS.get(username, "Mozilla/5.0")

    def action():
        return {"message": "DBSnapshot deleted successfully."}

    return execute_aws_action(username, role, "rds.amazonaws.com", "DeleteDBSnapshot", "us-east-1", ip, ua, {}, db, action)

@app.get("/api/aws/billing/view")
def view_billing(db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info), x_custom_ip: str = Header(None)):
    username, role = user_info
    ip = x_custom_ip or USER_HOME_IPS.get(username, "127.0.0.1")
    ua = USER_AGENTS.get(username, "Mozilla/5.0")

    def action():
        return {"amount_due": "535.80 USD", "currency": "USD", "month": "May 2026"}

    return execute_aws_action(username, role, "billing.amazonaws.com", "ViewBilling", "us-east-1", ip, ua, {}, db, action)

@app.post("/api/aws/billing/modify-payment")
def modify_payment(db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info), x_custom_ip: str = Header(None)):
    username, role = user_info
    ip = x_custom_ip or USER_HOME_IPS.get(username, "127.0.0.1")
    ua = USER_AGENTS.get(username, "Mozilla/5.0")

    def action():
        return {"message": "Payment methods updated."}

    return execute_aws_action(username, role, "billing.amazonaws.com", "ModifyPaymentMethods", "us-east-1", ip, ua, {}, db, action)

@app.get("/api/user/logs")
def get_user_logs(db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info)):
    username, role = user_info
    logs = db.query(CloudTrailLog).filter(CloudTrailLog.username == username).order_by(CloudTrailLog.id.desc()).limit(100).all()
    return [{"id": l.id, "eventTime": l.event_time, "eventName": l.event_name, "eventSource": l.event_source, "region": l.region, "ip": l.ip_address, "status": "AccessDenied" if l.error_code else "Success", "is_anomaly": l.is_anomaly} for l in logs]

@app.get("/api/admin/logs")
def get_admin_logs(db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info)):
    username, role = user_info
    if role != "Admin":
        raise HTTPException(status_code=403, detail="Только Администратор ИБ имеет доступ к дашборду")
    logs = db.query(CloudTrailLog).order_by(CloudTrailLog.id.desc()).limit(300).all()
    return [{
        "id": l.id,
        "eventTime": l.event_time,
        "eventName": l.event_name,
        "eventSource": l.event_source,
        "userName": l.username,
        "role": l.role,
        "region": l.region,
        "ip": l.ip_address,
        "userAgent": l.user_agent,
        "status": "AccessDenied" if l.error_code else "Success",
        "is_anomaly": l.is_anomaly
    } for l in logs]

@app.get("/api/admin/incidents")
def get_incidents(db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info)):
    username, role = user_info
    if role != "Admin":
        raise HTTPException(status_code=403, detail="Только Администратор ИБ имеет доступ")
    incidents = db.query(Incident).order_by(Incident.id.desc()).all()
    return [{
        "id": i.id,
        "timestamp": i.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        "userName": i.username,
        "role": i.role,
        "ip": i.ip_address,
        "anomalyScore": i.anomaly_score,
        "triggerEvent": i.trigger_event,
        "errors": json.loads(i.reconstruction_errors),
        "report": i.report_md,
        "isResolved": i.is_resolved
    } for i in incidents]

@app.post("/api/admin/incidents/{incident_id}/resolve")
def resolve_incident(incident_id: int, db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info)):
    username, role = user_info
    if role != "Admin":
        raise HTTPException(status_code=403, detail="Доступ запрещен")
    inc = db.query(Incident).get(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    inc.is_resolved = True
    db.commit()
    return {"message": "Incident marked as resolved"}

@app.get("/api/admin/stats")
def get_admin_stats(db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info)):
    username, role = user_info
    if role != "Admin":
        raise HTTPException(status_code=403, detail="Доступ запрещен")
    total_events = db.query(CloudTrailLog).count()
    active_alerts = db.query(Incident).filter(Incident.is_resolved == False).count()
    return {"totalEvents": total_events, "activeAlerts": active_alerts}

@app.get("/api/admin/users")
def get_admin_users(db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info)):
    username, role = user_info
    if role != "Admin":
        raise HTTPException(status_code=403, detail="Доступ запрещен")
    users = db.query(User).all()
    return [{"username": u.username, "role": u.role, "is_banned": u.is_banned} for u in users]

@app.post("/api/admin/users/{target_username}/ban")
def ban_user(target_username: str, db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info)):
    username, role = user_info
    if role != "Admin":
        raise HTTPException(status_code=403, detail="Доступ запрещен")
    user = db.query(User).filter(User.username == target_username).first()
    if not user:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    if user.username == "admin":
        raise HTTPException(status_code=400, detail="Нельзя заблокировать администратора")
    user.is_banned = True
    db.commit()
    return {"message": f"Пользователь {target_username} заблокирован"}

@app.post("/api/admin/users/{target_username}/unban")
def unban_user(target_username: str, db: SessionLocal = Depends(get_db), user_info=Depends(get_current_user_info)):
    username, role = user_info
    if role != "Admin":
        raise HTTPException(status_code=403, detail="Доступ запрещен")
    user = db.query(User).filter(User.username == target_username).first()
    if not user:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    user.is_banned = False
    db.commit()
    return {"message": f"Пользователь {target_username} разблокирован"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
