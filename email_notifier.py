import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import os

SMTP_SERVER = os.environ.get("SMTP_SERVER", "localhost")
SMTP_PORT = int(os.environ.get("SMTP_PORT", 1025))
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "security-alerts@company.local")

def send_incident_email(incident_id, username, role, score, threshold, report_md, trigger_event):
    """Формирует HTML-отчет и отправляет его по электронной почте администратору"""
    subject = f"[CRITICAL SECURITY ALERT] Anomaly Detected for User {username} ({role})"

    style_css = """body { font-family: 'Segoe UI', Arial, sans-serif; line-height: 1.6; color: #333; }
            .container { max-width: 600px; margin: 0 auto; padding: 20px; border: 1px solid #e2e8f0; border-radius: 8px; }
            .header { background-color: #e53e3e; color: white; padding: 15px; border-radius: 6px 6px 0 0; text-align: center; }
            .content { padding: 20px; background-color: #f7fafc; }
            .metric { font-size: 1.1em; font-weight: bold; color: #2d3748; }
            .badge { display: inline-block; padding: 4px 8px; background-color: #feb2b2; color: #9b2c2c; border-radius: 4px; font-size: 0.9em; font-weight: bold; }
            .footer { text-align: center; margin-top: 20px; font-size: 0.85em; color: #718096; }
            pre { background-color: #edf2f7; padding: 10px; border-radius: 4px; overflow-x: auto; font-family: monospace; }"""

    html_report = f"""
    <html>
    <head>
        <style>
            {style_css}
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h2>Security Alert: Anomaly Detected</h2>
            </div>
            <div class="content">
                <p>Hello Security Team,</p>
                <p>The LSTM Anomaly Detection System has detected suspicious behavior matching a threat profile.</p>

                <table style="width: 100%; border-collapse: collapse; margin-bottom: 20px;">
                    <tr>
                        <td style="padding: 8px 0; border-bottom: 1px solid #e2e8f0;"><strong>User:</strong></td>
                        <td style="padding: 8px 0; border-bottom: 1px solid #e2e8f0;">{username}</td>
                    </tr>
                    <tr>
                        <td style="padding: 8px 0; border-bottom: 1px solid #e2e8f0;"><strong>Role:</strong></td>
                        <td style="padding: 8px 0; border-bottom: 1px solid #e2e8f0;">{role}</td>
                    </tr>
                    <tr>
                        <td style="padding: 8px 0; border-bottom: 1px solid #e2e8f0;"><strong>Incident ID:</strong></td>
                        <td style="padding: 8px 0; border-bottom: 1px solid #e2e8f0;">{incident_id}</td>
                    </tr>
                    <tr>
                        <td style="padding: 8px 0; border-bottom: 1px solid #e2e8f0;"><strong>Anomaly Score:</strong></td>
                        <td style="padding: 8px 0; border-bottom: 1px solid #e2e8f0;">
                            <span class="badge">{score:.4f}</span> (Threshold: {threshold:.4f})
                        </td>
                    </tr>
                    <tr>
                        <td style="padding: 8px 0; border-bottom: 1px solid #e2e8f0;"><strong>Trigger Action:</strong></td>
                        <td style="padding: 8px 0; border-bottom: 1px solid #e2e8f0; font-family: monospace; color: #c53030;">{trigger_event}</td>
                    </tr>
                </table>

                <h3>Incident Breakdown</h3>
                <div>
                    {report_md.replace(chr(10), '<br>')}
                </div>
            </div>
            <div class="footer">
                <p>This is an automated message from LogSequence-Guard LSTM Engine.</p>
            </div>
        </div>
    </body>
    </html>
    """

    alerts_dir = "alerts"
    os.makedirs(alerts_dir, exist_ok=True)
    alert_filepath = os.path.join(alerts_dir, f"incident_{incident_id}.txt")
    with open(alert_filepath, "w", encoding="utf-8") as f:
        f.write(f"=== EMAIL SENT TO ADMIN ===\nSubject: {subject}\n\n{report_md}")

    print(f"[Notifier] Отчет по инциденту {incident_id} сохранен локально в {alert_filepath}")

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = "logsequence-guard@company.local"
        msg["To"] = ADMIN_EMAIL

        part = MIMEText(html_report, "html", "utf-8")
        msg.attach(part)

        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT, timeout=5) as server:
            if SMTP_USER and SMTP_PASSWORD:
                server.login(SMTP_USER, SMTP_PASSWORD)
            server.sendmail(msg["From"], [ADMIN_EMAIL], msg.as_string())
        print(f"[Notifier] Успешно отправлено письмо администратору для инцидента {incident_id}")
    except Exception as e:
        print(f"[Notifier] Предупреждение: Не удалось отправить письмо через SMTP ({e}). Отчет сохранен локально.")
