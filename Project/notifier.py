import requests
import smtplib
from email.mime.text import MIMEText
import threading
import sqlite3
import json

# ==========================================
# 🌟 从数据库动态获取配置
# ==========================================
def get_setting(key):
    try:
        conn = sqlite3.connect('sentinel_data.db', timeout=3)
        cursor = conn.cursor()
        cursor.execute("SELECT value FROM settings WHERE key=?", (key,))
        row = cursor.fetchone()
        conn.close()
        return row[0] if row else ""
    except:
        return ""

def send_discord(message):
    url = get_setting("discord_url")
    if not url: return
    try: requests.post(url, json={"content": message}, timeout=3)
    except: pass

def send_teams(message):
    url = get_setting("teams_url")
    if not url: return
    try:
        payload = {
            "type": "message",
            "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard", "version": "1.2",
                    "body": [{"type": "TextBlock", "text": "🛡️ Sentinel Security Alert", "weight": "Bolder", "color": "Attention"},
                             {"type": "TextBlock", "text": message, "wrap": True}]
                }
            }]
        }
        requests.post(url, json=payload, timeout=3)
    except: pass

def send_email(subject, body):
    sender = get_setting("gmail_sender")
    password = get_setting("gmail_pwd")
    receiver = get_setting("receiver_email")
    
    if not sender or not password or not receiver: return
    try:
        msg = MIMEText(body)
        msg['Subject'] = subject
        msg['From'] = sender
        msg['To'] = receiver
        with smtplib.SMTP_SSL('smtp.gmail.com', 465) as server:
            server.login(sender, password)
            server.send_message(msg)
    except Exception as e:
        print(f"[-] 邮件发送失败: {e}")

def _dispatch_alerts(ip, threat_type, payload):
    # 1. 组装不同平台的文本格式
    alert_text = (
        "🚨 **ANTI-WALL SECURITY ALERT** 🚨\n"
        "━━━━━━━━━━━━━━━━━━━━━━\n"
        f"**Threat Type:** {threat_type}\n"
        f"**Attacker IP:** {ip}\n"
        f"**Raw Payload:** `{payload[:80]}`\n"
        "━━━━━━━━━━━━━━━━━━━━━━\n"
        "🔴 Action Taken: IP Permanently Banned."
    )
    plain_text = alert_text.replace('**', '').replace('`', '')
    
    # Graph API 邮件需要 HTML 格式
    html_body = f"""
    <h2>🚨 ANTI-WALL SECURITY ALERT</h2>
    <ul style="font-size: 16px;">
        <li><b>Threat Type:</b> <span style="color:red;">{threat_type}</span></li>
        <li><b>Attacker IP:</b> {ip}</li>
        <li><b>Raw Payload:</b> <code>{payload[:80]}</code></li>
        <li><b>Action:</b> IP Permanently Banned</li>
    </ul>
    """
    
    # 2. 🚀 第一梯队：全平台 IM 瞬间触达 (Webhook)
    send_discord(alert_text)
    send_teams(alert_text)
    send_google_chat_alert(ip, threat_type, payload) # 🌟 挂载 Google Chat

    # 3. 🚀 第二梯队：企业级邮件 (Microsoft Graph API)
    subject = f"CRITICAL ALERT: {threat_type} detected from {ip}"
    graph_success = send_alert_via_graph(subject, html_body) # 🌟 尝试调用现代微软接口

    # 4. 🚀 容灾机制：如果没配置微软 API 或发送失败，用旧版 Gmail SMTP 补救
    if not graph_success:
        print("[!] 切换至 Gmail SMTP 备用通道发信...")
        send_email(subject, plain_text)

def trigger_all_alerts(ip, threat_type, payload):
    if isinstance(payload, bytes): payload = payload.decode('utf-8', 'ignore')
    thread = threading.Thread(target=_dispatch_alerts, args=(ip, threat_type, payload))
    thread.daemon = True
    thread.start()


# 🌟 新增：Microsoft Graph API 发送核心
def send_alert_via_graph(subject, html_body):
    # 1. 从数据库读取微软配置和收件人
    conn = sqlite3.connect('sentinel_data.db', timeout=2)
    cursor = conn.cursor()
    cursor.execute("SELECT key, value FROM settings")
    settings = dict(cursor.fetchall())
    conn.close()

    tenant_id = settings.get('ms_tenant_id')
    client_id = settings.get('ms_client_id')
    client_secret = settings.get('ms_client_secret')
    sender_email = settings.get('ms_sender_email')
    receiver_email = settings.get('receiver_email')

    # 如果没有配置完整，直接跳过
    if not all([tenant_id, client_id, client_secret, sender_email, receiver_email]):
        return False

    try:
        # 2. 带着 Secret 去微软申请 Token (获取通行证)
        token_url = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
        token_data = {
            'grant_type': 'client_credentials',
            'client_id': client_id,
            'client_secret': client_secret,
            'scope': 'https://graph.microsoft.com/.default'
        }
        token_response = requests.post(token_url, data=token_data, timeout=5).json()
        access_token = token_response.get('access_token')

        if not access_token:
            print("[警告] MS Graph Token 获取失败: 检查凭证是否正确")
            return False

        # 3. 拿到 Token 后，调用发信 API 发送邮件
        mail_url = f"https://graph.microsoft.com/v1.0/users/{sender_email}/sendMail"
        headers = {
            'Authorization': f'Bearer {access_token}',
            'Content-Type': 'application/json'
        }
        mail_payload = {
            "message": {
                "subject": subject,
                "body": { "contentType": "HTML", "content": html_body },
                "toRecipients": [ { "emailAddress": { "address": receiver_email } } ]
            },
            "saveToSentItems": "false" # 不保存到发件箱
        }
        
        response = requests.post(mail_url, headers=headers, json=mail_payload, timeout=5)
        if response.status_code == 202:
            print("✅ Microsoft Graph API 邮件发送成功！")
            return True
        else:
            print(f"❌ Microsoft Graph 邮件发送失败: {response.text}")
            return False
            
    except Exception as e:
        print(f"❌ Microsoft Graph 发送发生异常: {e}")
        return False
    
def send_google_chat_alert(ip, attack_type, payload):
    # 1. 从数据库读取 Google Chat 的 Webhook URL
    conn = sqlite3.connect('sentinel_data.db', timeout=2)
    cursor = conn.cursor()
    cursor.execute("SELECT value FROM settings WHERE key='google_chat_url'")
    row = cursor.fetchone()
    conn.close()

    if not row or not row[0]:
        return False # 如果没配置，直接跳过
    
    webhook_url = row[0].strip()

    # 2. 组装 Google Chat 专属的 Markdown 消息格式
    # Google Chat 支持简单的 Markdown，比如 *粗体*
    message_text = f"""
🚨 *AntiWall WAF Security Alert* 🚨
*Target IP:* {ip}
*Threat Type:* {attack_type}
*Payload Snippet:* `{payload[:50]}...`
*Action Taken:* IP has been permanently banned.
    """

    # 3. 发送 POST 请求
    try:
        response = requests.post(
            webhook_url, 
            headers={'Content-Type': 'application/json'},
            data=json.dumps({"text": message_text}),
            timeout=3
        )
        if response.status_code == 200:
            print("✅ Google Chat 告警发送成功！")
            return True
        else:
            print(f"❌ Google Chat 发送失败: {response.status_code}")
            return False
    except Exception as e:
        print(f"❌ Google Chat 请求异常: {e}")
        return False