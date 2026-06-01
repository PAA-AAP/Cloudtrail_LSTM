import json
import numpy as np
import torch
import torch.nn as nn
import torch.optim as optim
from torch.utils.data import Dataset, DataLoader
from datetime import datetime

torch.manual_seed(42)
np.random.seed(42)

SEQ_LEN = 15
BATCH_SIZE = 64
EPOCHS = 8
HIDDEN_DIM = 64
LEARNING_RATE = 0.003
DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")

def parse_time(t_str):
    return datetime.strptime(t_str, "%Y-%m-%dT%H:%M:%SZ")

def calculate_time_features(event_time):
    hour = event_time.hour
    minute = event_time.minute
    total_minutes = hour * 60 + minute
    day_minutes = 24 * 60

    sin_time = np.sin(2 * np.pi * total_minutes / day_minutes)
    cos_time = np.cos(2 * np.pi * total_minutes / day_minutes)
    return sin_time, cos_time

def build_vocabularies(train_logs):
    """Строит справочники категориальных полей"""
    vocabs = {
        "eventName": {"<PAD>": 0, "<UNK>": 1},
        "eventSource": {"<PAD>": 0, "<UNK>": 1},
        "awsRegion": {"<PAD>": 0, "<UNK>": 1},
        "role": {"<PAD>": 0, "<UNK>": 1},
        "IP_Category": {"<PAD>": 0, "home": 1, "other": 2, "malicious": 3}
    }

    for event in train_logs:
        ev_name = event["eventName"]
        ev_source = event["eventSource"]
        region = event["awsRegion"]
        role = event["userIdentity"]["role"]

        if ev_name not in vocabs["eventName"]:
            vocabs["eventName"][ev_name] = len(vocabs["eventName"])
        if ev_source not in vocabs["eventSource"]:
            vocabs["eventSource"][ev_source] = len(vocabs["eventSource"])
        if region not in vocabs["awsRegion"]:
            vocabs["awsRegion"][region] = len(vocabs["awsRegion"])
        if role not in vocabs["role"]:
            vocabs["role"][role] = len(vocabs["role"])

    return vocabs

def preprocess_logs(logs, vocabs, is_train=True, max_td=None):
    """Преобразует логи в числовые признаки для обучения"""
    processed = []

    user_events = {}
    for event in logs:
        user = event["userIdentity"]["userName"]
        if user not in user_events:
            user_events[user] = []
        user_events[user].append(event)

    for user, events in user_events.items():
        events.sort(key=lambda x: parse_time(x["eventTime"]))

        prev_time = None
        for event in events:
            curr_time = parse_time(event["eventTime"])

            if prev_time is None:
                time_diff = 0.0
            else:
                time_diff = (curr_time - prev_time).total_seconds()
            prev_time = curr_time

            ip = event["sourceIPAddress"]
            from log_generator import USER_HOME_IPS, ANOMALOUS_IP
            username = event["userIdentity"]["userName"]
            home_ip = USER_HOME_IPS.get(username, "")

            if ip == home_ip:
                ip_cat = "home"
            elif ip == ANOMALOUS_IP:
                ip_cat = "malicious"
            else:
                ip_cat = "other"

            sin_t, cos_t = calculate_time_features(curr_time)
            access_denied = 1.0 if event.get("errorCode") == "AccessDenied" else 0.0

            ev_name_idx = vocabs["eventName"].get(event["eventName"], vocabs["eventName"]["<UNK>"])
            ev_source_idx = vocabs["eventSource"].get(event["eventSource"], vocabs["eventSource"]["<UNK>"])
            region_idx = vocabs["awsRegion"].get(event["awsRegion"], vocabs["awsRegion"]["<UNK>"])
            role_idx = vocabs["role"].get(event["userIdentity"]["role"], vocabs["role"]["<UNK>"])
            ip_cat_idx = vocabs["IP_Category"].get(ip_cat, vocabs["IP_Category"]["other"])

            processed.append({
                "user": user,
                "time_diff": time_diff,
                "time_sin": sin_t,
                "time_cos": cos_t,
                "access_denied": access_denied,
                "eventName": ev_name_idx,
                "eventSource": ev_source_idx,
                "awsRegion": region_idx,
                "role": role_idx,
                "IP_Category": ip_cat_idx,
                "is_anomaly": event.get("is_anomaly", False)
            })

    time_diffs = [p["time_diff"] for p in processed]
    log_tds = np.log1p(time_diffs)

    if is_train:
        max_td = float(np.max(log_tds)) if len(log_tds) > 0 else 1.0

    for p, log_td in zip(processed, log_tds):
        p["time_diff_scaled"] = float(log_td / max_td) if max_td > 0 else 0.0

    return processed, max_td

def extract_sliding_windows(processed_logs, seq_len):
    """Разбивает последовательность событий каждого пользователя на скользящие окна"""
    user_windows = {}
    for p in processed_logs:
        user = p["user"]
        if user not in user_windows:
            user_windows[user] = []
        user_windows[user].append(p)

    windows_cat = []
    windows_num = []
    labels = []

    for user, events in user_windows.items():
        if len(events) < seq_len:
            pad_size = seq_len - len(events)
            padded = []
            for _ in range(pad_size):
                padded.append({
                    "eventName": 0, "eventSource": 0, "awsRegion": 0, "role": 0, "IP_Category": 0,
                    "time_sin": 0.0, "time_cos": 0.0, "time_diff_scaled": 0.0, "access_denied": 0.0,
                    "is_anomaly": False
                })
            padded.extend(events)

            cat_seq = {
                "eventName": [e["eventName"] for e in padded],
                "eventSource": [e["eventSource"] for e in padded],
                "awsRegion": [e["awsRegion"] for e in padded],
                "role": [e["role"] for e in padded],
                "IP_Category": [e["IP_Category"] for e in padded],
            }
            num_seq = [
                [e["time_sin"], e["time_cos"], e["time_diff_scaled"], e["access_denied"]]
                for e in padded
            ]

            windows_cat.append(cat_seq)
            windows_num.append(num_seq)
            labels.append(any(e["is_anomaly"] for e in padded))
        else:
            for idx in range(len(events) - seq_len + 1):
                window = events[idx : idx + seq_len]

                cat_seq = {
                    "eventName": [e["eventName"] for e in window],
                    "eventSource": [e["eventSource"] for e in window],
                    "awsRegion": [e["awsRegion"] for e in window],
                    "role": [e["role"] for e in window],
                    "IP_Category": [e["IP_Category"] for e in window],
                }
                num_seq = [
                    [e["time_sin"], e["time_cos"], e["time_diff_scaled"], e["access_denied"]]
                    for e in window
                ]

                windows_cat.append(cat_seq)
                windows_num.append(num_seq)
                labels.append(any(e["is_anomaly"] for e in window))

    return windows_cat, windows_num, labels

class CloudTrailDataset(Dataset):
    def __init__(self, windows_cat, windows_num, labels):
        self.windows_cat = windows_cat
        self.windows_num = torch.tensor(windows_num, dtype=torch.float32)
        self.labels = torch.tensor(labels, dtype=torch.float32)

    def __len__(self):
        return len(self.windows_num)

    def __getitem__(self, idx):
        cat_data = {k: torch.tensor(v, dtype=torch.long) for k, v in self.windows_cat[idx].items()}
        return cat_data, self.windows_num[idx], self.labels[idx]

class LSTMAutoencoder(nn.Module):
    def __init__(self, vocab_sizes, embed_dims, hidden_dim, seq_len):
        super().__init__()
        self.seq_len = seq_len
        self.hidden_dim = hidden_dim

        self.emb_event = nn.Embedding(vocab_sizes['eventName'], embed_dims['eventName'])
        self.emb_source = nn.Embedding(vocab_sizes['eventSource'], embed_dims['eventSource'])
        self.emb_region = nn.Embedding(vocab_sizes['awsRegion'], embed_dims['awsRegion'])
        self.emb_role = nn.Embedding(vocab_sizes['role'], embed_dims['role'])
        self.emb_ip = nn.Embedding(vocab_sizes['IP_Category'], embed_dims['IP_Category'])

        input_dim = (embed_dims['eventName'] + embed_dims['eventSource'] + 
                     embed_dims['awsRegion'] + embed_dims['role'] + 
                     embed_dims['IP_Category'] + 4)

        self.encoder = nn.LSTM(input_dim, hidden_dim, batch_first=True)
        self.decoder = nn.LSTM(input_dim, hidden_dim, batch_first=True)

        self.head_event = nn.Linear(hidden_dim, vocab_sizes['eventName'])
        self.head_source = nn.Linear(hidden_dim, vocab_sizes['eventSource'])
        self.head_region = nn.Linear(hidden_dim, vocab_sizes['awsRegion'])
        self.head_ip = nn.Linear(hidden_dim, vocab_sizes['IP_Category'])
        self.head_num = nn.Linear(hidden_dim, 4)

    def forward(self, x_cat, x_num):
        e_event = self.emb_event(x_cat['eventName'])
        e_source = self.emb_source(x_cat['eventSource'])
        e_region = self.emb_region(x_cat['awsRegion'])
        e_role = self.emb_role(x_cat['role'])
        e_ip = self.emb_ip(x_cat['IP_Category'])

        x_emb = torch.cat([e_event, e_source, e_region, e_role, e_ip, x_num], dim=-1)

        _, (h, c) = self.encoder(x_emb)

        batch_size = x_emb.size(0)
        dec_input = torch.zeros(batch_size, self.seq_len, x_emb.size(-1), device=x_emb.device)

        dec_out, _ = self.decoder(dec_input, (h, c))

        pred_event = self.head_event(dec_out)
        pred_source = self.head_source(dec_out)
        pred_region = self.head_region(dec_out)
        pred_ip = self.head_ip(dec_out)
        pred_num = self.head_num(dec_out)

        return pred_event, pred_source, pred_region, pred_ip, pred_num

def compute_loss(pred, true, criterion_ce, criterion_mse):
    """Вычисляет суммарные и пошаговые потери восстановления для XAI"""
    pred_event, pred_source, pred_region, pred_ip, pred_num = pred
    true_cat, true_num = true

    loss_event = criterion_ce(pred_event.transpose(1, 2), true_cat["eventName"])
    loss_source = criterion_ce(pred_source.transpose(1, 2), true_cat["eventSource"])
    loss_region = criterion_ce(pred_region.transpose(1, 2), true_cat["awsRegion"])
    loss_ip = criterion_ce(pred_ip.transpose(1, 2), true_cat["IP_Category"])

    loss_num = criterion_mse(pred_num, true_num)
    loss_num_sum = loss_num.sum(dim=-1)

    loss_steps = loss_event + loss_source + loss_region + loss_ip + loss_num_sum

    return loss_steps, {
        "event": loss_event,
        "source": loss_source,
        "region": loss_region,
        "ip": loss_ip,
        "num": loss_num
    }

def main():
    print("Загрузка данных...")
    with open("train_logs.json", "r", encoding="utf-8") as f:
        train_raw = json.load(f)
    with open("test_logs.json", "r", encoding="utf-8") as f:
        test_raw = json.load(f)

    vocabs = build_vocabularies(train_raw)

    train_proc, max_td = preprocess_logs(train_raw, vocabs, is_train=True)
    test_proc, _ = preprocess_logs(test_raw, vocabs, is_train=False, max_td=max_td)

    tr_cat, tr_num, tr_labels = extract_sliding_windows(train_proc, SEQ_LEN)
    te_cat, te_num, te_labels = extract_sliding_windows(test_proc, SEQ_LEN)

    train_dataset = CloudTrailDataset(tr_cat, tr_num, tr_labels)
    test_dataset = CloudTrailDataset(te_cat, te_num, te_labels)

    train_loader = DataLoader(train_dataset, batch_size=BATCH_SIZE, shuffle=True)
    test_loader = DataLoader(test_dataset, batch_size=BATCH_SIZE, shuffle=False)

    vocab_sizes = {k: len(v) for k, v in vocabs.items()}
    embed_dims = {
        "eventName": 16,
        "eventSource": 8,
        "awsRegion": 8,
        "role": 8,
        "IP_Category": 4
    }

    model = LSTMAutoencoder(vocab_sizes, embed_dims, HIDDEN_DIM, SEQ_LEN).to(DEVICE)
    optimizer = optim.Adam(model.parameters(), lr=LEARNING_RATE)
    criterion_ce = nn.CrossEntropyLoss(reduction='none')
    criterion_mse = nn.MSELoss(reduction='none')

    print("Начало обучения модели LSTM Autoencoder...")
    model.train()
    for epoch in range(EPOCHS):
        total_loss = 0.0
        for batch_cat, batch_num, _ in train_loader:
            batch_cat = {k: v.to(DEVICE) for k, v in batch_cat.items()}
            batch_num = batch_num.to(DEVICE)

            optimizer.zero_grad()

            pred = model(batch_cat, batch_num)
            loss_steps, _ = compute_loss(pred, (batch_cat, batch_num), criterion_ce, criterion_mse)
            loss = loss_steps.mean()

            loss.backward()
            optimizer.step()

            total_loss += loss.item() * batch_num.size(0)

        epoch_loss = total_loss / len(train_dataset)
        print(f"Эпоха {epoch+1}/{EPOCHS} | Потери (MSE+CE): {epoch_loss:.4f}")

    print("Вычисление порога и оценка качества на тестовой выборке...")
    model.eval()

    train_errors = []
    with torch.no_grad():
        for batch_cat, batch_num, _ in DataLoader(train_dataset, batch_size=BATCH_SIZE, shuffle=False):
            batch_cat = {k: v.to(DEVICE) for k, v in batch_cat.items()}
            batch_num = batch_num.to(DEVICE)
            pred = model(batch_cat, batch_num)
            loss_steps, _ = compute_loss(pred, (batch_cat, batch_num), criterion_ce, criterion_mse)
            win_errors = loss_steps.mean(dim=1).cpu().numpy()
            train_errors.extend(win_errors)

    threshold = float(np.percentile(train_errors, 96.5))
    print(f"Вычислен порог детекции (tau): {threshold:.4f}")

    test_errors = []
    true_labels = []
    with torch.no_grad():
        for batch_cat, batch_num, labels in test_loader:
            batch_cat = {k: v.to(DEVICE) for k, v in batch_cat.items()}
            batch_num = batch_num.to(DEVICE)
            pred = model(batch_cat, batch_num)
            loss_steps, _ = compute_loss(pred, (batch_cat, batch_num), criterion_ce, criterion_mse)
            win_errors = loss_steps.mean(dim=1).cpu().numpy()
            test_errors.extend(win_errors)
            true_labels.extend(labels.numpy())

    test_errors = np.array(test_errors)
    true_labels = np.array(true_labels)

    pred_labels = (test_errors > threshold).astype(float)

    tp = np.sum((pred_labels == 1) & (true_labels == 1))
    fp = np.sum((pred_labels == 1) & (true_labels == 0))
    fn = np.sum((pred_labels == 0) & (true_labels == 1))
    tn = np.sum((pred_labels == 0) & (true_labels == 0))

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
    accuracy = (tp + tn) / len(true_labels)

    print(f"\n--- Метрики на Тестовом Датасете ---")
    print(f"Точность (Precision): {precision:.4f} (какой % алертов реальный)")
    print(f"Полнота (Recall): {recall:.4f} (какой % атак обнаружили)")
    print(f"F1-Score: {f1:.4f}")
    print(f"Accuracy: {accuracy:.4f}")
    print(f"Истинные аномалии (TP): {tp}, Ложные тревоги (FP): {fp}")
    print(f"Пропущенные атаки (FN): {fn}, Легитимные сессии (TN): {tn}")

    torch.save(model.state_dict(), "best_model.pth")
    print("Веса модели сохранены в best_model.pth")

    config = {
        "vocabs": vocabs,
        "max_time_diff": max_td,
        "threshold": threshold,
        "seq_len": SEQ_LEN,
        "hidden_dim": HIDDEN_DIM,
        "vocab_sizes": vocab_sizes,
        "embed_dims": embed_dims
    }
    with open("model_config.json", "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2, ensure_ascii=False)
    print("Конфигурация и словари сохранены in model_config.json")

if __name__ == "__main__":
    main()
