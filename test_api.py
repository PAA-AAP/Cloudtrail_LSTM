import requests
import time
import os

API_URL = "http://127.0.0.1:8000"

def run_test():
    print("=== ЗАПУСК СКВОЗНОГО ИНТЕГРАЦИОННОГО ТЕСТА ===")

    print("\n[Шаг 1] Авторизация пользователя dev-ivan...")
    login_res = requests.post(f"{API_URL}/api/login", json={"username": "dev-ivan", "password": "dev123"})
    if login_res.status_code != 200:
        print("Ошибка авторизации!")
        return
    token = login_res.json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    print("\n[Шаг 2] Выполнение легитимных действий (S3, Lambda) с домашнего IP...")
    get_res = requests.get(f"{API_URL}/api/aws/s3/get-object?bucket=company-source-code&key=main.py", headers=headers)
    print(f"S3 GetObject: {get_res.status_code} (Доступ разрешен)")

    inv_res = requests.post(f"{API_URL}/api/aws/lambda/invoke", json={"name": "processBillings"}, headers=headers)
    print(f"Lambda Invoke: {inv_res.status_code} (Выполнено)")

    print("\n[Шаг 3] Имитация попытки превышения прав (запуск инстансов разработчиком)...")
    ec2_res = requests.post(f"{API_URL}/api/aws/ec2/run-instances", json={"instance_type": "p3.8xlarge", "region": "us-east-1"}, headers=headers)
    print(f"EC2 RunInstances (Ожидается 403): {ec2_res.status_code} (Заблокировано)")

    print("\n[Шаг 4] Симуляция атаки (вход с Hacker IP, массовая утечка данных)...")
    hacker_headers = {
        "Authorization": f"Bearer {token}",
        "X-Custom-Ip": "45.89.230.12"
    }

    requests.post(f"{API_URL}/api/login", json={"username": "dev-ivan", "password": "dev123"}, headers={"X-Custom-Ip": "45.89.230.12"})

    for i in range(8):
        requests.get(f"{API_URL}/api/aws/s3/get-object?bucket=company-source-code&key=main.py", headers=hacker_headers)
        time.sleep(0.1)
    print("Массовое скачивание данных с бакета S3 завершено.")

    upd_res = requests.post(f"{API_URL}/api/aws/lambda/update-function-code", json={"name": "processBillings", "code": "def handler(): import os; os.system('malicious-cmd')"}, headers=hacker_headers)
    print(f"Обновление кода Lambda-функции: {upd_res.status_code}")

    inv_res = requests.post(f"{API_URL}/api/aws/lambda/invoke", json={"name": "processBillings"}, headers=hacker_headers)
    print(f"Запуск измененной Lambda-функции: {inv_res.status_code}")

    print("\nОжидание анализа модели...")
    time.sleep(3)

    print("\n[Шаг 5] Проверка генерации алерта безопасности администратора...")
    admin_login = requests.post(f"{API_URL}/api/login", json={"username": "admin", "password": "admin123"})
    admin_token = admin_login.json()["token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    incidents_res = requests.get(f"{API_URL}/api/admin/incidents", headers=admin_headers)
    incidents = incidents_res.json()

    if len(incidents) > 0:
        latest = incidents[0]
        print(f"УСПЕХ! Обнаружен инцидент безопасности:")
        print(f"- Пользователь: {latest['userName']}")
        print(f"- Оценка аномальности (Score): {latest['anomalyScore']:.4f}")
        print(f"- Действие-триггер: {latest['triggerEvent']}")
        print(f"- Статус: {latest['isResolved']}")

        print(f"\n[Шаг 6] Проверка наличия email-отчета в директории alerts/...")
        alerts = os.listdir("alerts")
        if alerts:
            print(f"Отчеты на диске: {alerts}")
            with open(f"alerts/{alerts[0]}", "r", encoding="utf-8") as f:
                print("\nСодержимое первого отчета:")
                print(f.read()[:500] + "\n...[содержимое урезано]...")
        else:
            print("Предупреждение: Файлы отчетов в папке alerts/ не найдены.")

        print("\n[Шаг 7] Закрытие инцидента в системе...")
        res_res = requests.post(f"{API_URL}/api/admin/incidents/{latest['id']}/resolve", headers=admin_headers)
        print(f"Закрытие инцидента: {res_res.status_code} ({res_res.json()['message']})")
    else:
        print("ФЕЙЛ: Инциденты не обнаружены!")

if __name__ == "__main__":
    run_test()
