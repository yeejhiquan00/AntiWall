from flask import Flask, request, Response
import requests
import sqlite3
import datetime
import threading
import time
import urllib.parse
# 引入我们写好的告警模块 (确保 notifier.py 在同目录下)
from notifier import trigger_all_alerts 

app = Flask(__name__)

# === 1. 系统配置 ===
# BACKEND_SERVER = "http://127.0.0.1:5050"
# 🌟 新增：动态获取后端业务服务器地址
def get_backend_target():
    try:
        conn = sqlite3.connect(DB_NAME, timeout=2)
        cursor = conn.cursor()
        cursor.execute("SELECT value FROM settings WHERE key='backend_target'")
        row = cursor.fetchone()
        conn.close()
        if row and row[0]:
            target = row[0].strip()
            # 自动补全 http:// 协议头
            if not target.startswith("http"):
                target = "http://" + target
            return target
    except:
        pass
    return "http://127.0.0.1:5051" # 默认保底目标
DB_NAME = "sentinel_data.db"

# 特征库
SIGNATURES = {
    "SQL Injection": [b"SELECT", b"UNION", b"DROP", b"OR 1=1"],
    "XSS Attack": [b"<SCRIPT", b"ALERT(", b"ONERROR="],
    "RCE Vulnerability": [b"WHOAMI", b"CMD.EXE", b"SYSTEM("]
}

def sync_global_threat_intel():
    global SIGNATURES, PERMANENT_BLACKLIST
    while True:
        try:
            print("\n[*] 🌐 Connecting to OSINT...")
            
            # ==========================================
            # 维度 1: 实时恶意 IP 库 (对抗 DDoS 僵尸网络、扫描器)
            # ==========================================
            ip_resp = requests.get("https://api.blocklist.de/getlast.php?time=3600", timeout=10)
            if ip_resp.status_code == 200:
                bad_ips = ip_resp.text.splitlines()
                added_count = 0
                for ip in bad_ips:
                    if ip not in PERMANENT_BLACKLIST:
                        PERMANENT_BLACKLIST.add(ip)
                        added_count += 1
                if added_count > 0:
                    print(f"[+] 🛑 Defense Update: Add {added_count} attacker IP in blacklist")

            # ==========================================
            # 维度 2: 动态特征码更新 (对抗 SQLi, XSS, RCE 最新变种)
            # ==========================================
            # 设定各大安全社区的最新载荷字典源
            payload_sources = {
                "SQL Injection": "https://raw.githubusercontent.com/payloadbox/sql-injection-payload-list/master/Intruder/exploit/1_URI-SQLi.txt",
                "XSS Attack": "https://raw.githubusercontent.com/payloadbox/xss-payload-list/master/Intruder/xss-payload-list.txt",
                "RCE Vulnerability": "https://raw.githubusercontent.com/payloadbox/command-injection-payload-list/master/payloads.txt"
            }

            for attack_type, url in payload_sources.items():
                resp = requests.get(url, timeout=10)
                if resp.status_code == 200:
                    # 提取前 50 个最新的高危特征，防止内存撑爆导致 WAF 性能下降
                    payloads = resp.text.splitlines()[:50]
                    new_signatures = [p.upper().encode('utf-8') for p in payloads if p.strip()]
                    
                    # 动态合并进现有的 WAF 特征库并去重
                    SIGNATURES[attack_type].extend(new_signatures)
                    SIGNATURES[attack_type] = list(set(SIGNATURES[attack_type]))
                    
            print(f"[+] 💉 漏洞库更新成功! 当前规模 | SQLi: {len(SIGNATURES['SQL Injection'])} | XSS: {len(SIGNATURES['XSS Attack'])} | RCE: {len(SIGNATURES['RCE Vulnerability'])}")

        except Exception as e:
            print(f"[-] ⚠️ Connection deny (Please waiting to coonection in next session.): {e}")
            
        # 每隔 1 小时自动拉取一次世界最新数据
        # (演示时为了马上看到效果，可以改成 time.sleep(15) 每 15 秒拉取一次)
        time.sleep(3600)

# === 域名指纹与白名单 (金融级安全增强) ===
AUTHORIZED_DOMAINS = ["familyyee.com", "cloud.familyyee.com", "portal.familyyee.com", "127.0.0.1", "localhost"]
FORBIDDEN_EXTENSIONS = [b".PHP", b".JSP", b".SH", b".BAT", b".EXE", b".DLL", b".CGI"]
MALICIOUS_CONTENTS = [b"<?PHP", b"EVAL($_", b"SYSTEM($_", b"BASE64_DECODE(", b"WGET HTTP", b"#!/BIN/BASH"]

# === 2. 内存与数据库联动 ===
PERMANENT_BLACKLIST = set() 

# -- DDOS 触发设置
REQUEST_HISTORY = {}  
MAX_REQUESTS = 5      
TIME_WINDOW = 5      

def get_allowed_domains():
    try:
        conn = sqlite3.connect(DB_NAME, timeout=2)
        cursor = conn.cursor()
        cursor.execute("SELECT value FROM settings WHERE key='allowed_domains'")
        row = cursor.fetchone()
        conn.close()
        if row and row[0]:
            # 将字符串 "127.0.0.1, localhost" 转为列表 ['127.0.0.1', 'localhost']
            return [d.strip() for d in row[0].split(',')]
    except:
        pass
    # 如果数据库读取失败，返回默认保底名单
    return ["127.0.0.1", "localhost"]

def init_db():
    try:
        conn = sqlite3.connect(DB_NAME, timeout=10)
        cursor = conn.cursor()
        # alerts 表包含 user_agent
        cursor.execute('''CREATE TABLE IF NOT EXISTS alerts (
                            id INTEGER PRIMARY KEY AUTOINCREMENT, 
                            timestamp TEXT, src_ip TEXT, dst_ip TEXT, 
                            attack_type TEXT, payload TEXT, risk_level TEXT, user_agent TEXT)''')
        cursor.execute('''CREATE TABLE IF NOT EXISTS blacklist (ip TEXT PRIMARY KEY, reason TEXT, timestamp TEXT)''')
        cursor.execute("SELECT ip FROM blacklist")
        for row in cursor.fetchall():
            PERMANENT_BLACKLIST.add(row[0])
        conn.commit()
        conn.close()
        print(f"[*] WAF databse already update. This IP already blacklist 数量: {len(PERMANENT_BLACKLIST)}")
    except Exception as e:
        print(f"[-] DB Error: {e}")

init_db()

def ban_ip_permanently(ip, reason):
    if ip in PERMANENT_BLACKLIST: return
    PERMANENT_BLACKLIST.add(ip)
    try:
        conn = sqlite3.connect(DB_NAME, timeout=10)
        cursor = conn.cursor()
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute("INSERT OR IGNORE INTO blacklist (ip, reason, timestamp) VALUES (?, ?, ?)", (ip, reason, timestamp))
        conn.commit()
        conn.close()
        print(f"\n[☠️ 终极制裁] IP: {ip} 已被永久列入黑名单！原因: {reason}")
    except: pass

def save_to_db(src_ip, dst_ip, attack_type, payload, risk_level, user_agent):
    try:
        conn = sqlite3.connect(DB_NAME, timeout=10)
        cursor = conn.cursor()
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        if isinstance(payload, bytes): payload_text = payload[:80].decode('utf-8', 'ignore')
        else: payload_text = str(payload)[:80]
            
        cursor.execute("INSERT INTO alerts (timestamp, src_ip, dst_ip, attack_type, payload, risk_level, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?)",
                       (timestamp, src_ip, dst_ip, attack_type, payload_text, risk_level, user_agent))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[-] 保存警报失败: {e}")

def check_ddos(ip):
    current_time = time.time()
    if ip not in REQUEST_HISTORY: REQUEST_HISTORY[ip] = []
    REQUEST_HISTORY[ip].append(current_time)
    # 核心算法：滑动时间窗口。只保留最近 5 秒内的请求记录
    REQUEST_HISTORY[ip] = [t for t in REQUEST_HISTORY[ip] if current_time - t <= TIME_WINDOW]
    # 如果 5 秒内请求超过 5 次，判定为 DDoS
    return len(REQUEST_HISTORY[ip]) > MAX_REQUESTS

def scan_malware(payload_bytes):
    payload_upper = payload_bytes.upper()
    if b'FILENAME="' in payload_upper:
        for ext in FORBIDDEN_EXTENSIONS:
            if ext + b'"' in payload_upper: return f"Illegal File Extension ({ext.decode('utf-8')})"
    for content in MALICIOUS_CONTENTS:
        if content in payload_upper: return "Malicious File Content (WebShell/Trojan)"
    return None

def analyze_payload(payload_bytes):
    payload_upper = payload_bytes.upper()
    for attack_type, keywords in SIGNATURES.items():
        for keyword in keywords:
            if keyword in payload_upper: return attack_type
    return None

def get_permanent_block_page(ip):
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Access Deny | AntiWall</title>
        <style>
            /* CSS braces are double {{ }} for Python f-string compatibility */
            * {{
                box-sizing: border-box;
                margin: 0;
                padding: 0;
            }}

            body {{ 
                background-color: #0d1117; 
                color: #c9d1d9; 
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; 
                display: flex;
                justify-content: center;
                align-items: center;
                height: 100vh;
                text-align: center;
            }}

            .info-card {{
                background: #161b22;
                padding: 60px 50px;
                border-radius: 12px;
                border: 1px solid #30363d;
                box-shadow: 0 8px 24px rgba(0, 0, 0, 0.3);
                max-width: 90%;
                width: 600px;
            }}

            .icon {{
                font-size: 4em;
                margin-bottom: 20px;
                color: #58a6ff;
            }}

            h1 {{ 
                font-size: 2.2em; 
                margin-bottom: 30px; 
                color: #f0f6fc; 
                letter-spacing: 1px;
                font-weight: 600;
            }}

            p {{ 
                font-size: 1.1em; 
                color: #8b949e; 
                line-height: 1.6;
                margin-bottom: 12px;
            }}

            .ip {{ 
                color: #f0f6fc; 
                background: #21262d; 
                border: 1px solid #30363d;
                padding: 5px 12px; 
                border-radius: 6px;
                font-weight: bold;
                font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace;
                display: inline-block;
                margin: 0 5px;
            }}

            .footer {{
                margin-top: 40px;
                font-size: 0.9em;
                color: #555;
                border-top: 1px solid #30363d;
                padding-top: 20px;
            }}
        </style>
    </head>
    <body>
        <div class="info-card">
            <div class="icon">🛡️</div>
            <h1>Access Restricted</h1>
            <p>The security system has detected suspicious activity.</p>
            <p>Your IP address <span class="ip">{ip}</span> has been temporarily blocked from accessing this server.</p>
            <p class="footer">
                If you believe this is an error, please contact the system administrator.
            </p>
        </div>
    </body>
    </html>
    """

def generate_403_response(ip):
    """生成带有强制不缓存 Header 的 403 拦截响应"""
    html_content = get_permanent_block_page(ip)
    resp = Response(html_content, status=403, mimetype='text/html')
    # 🌟 核心防缓存魔法：告诉 CF 和浏览器绝对不要缓存这个封禁页面！
    resp.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    resp.headers['Pragma'] = 'no-cache'
    resp.headers['Expires'] = '0'
    return resp

# === 3. 内部控制 API (面板一键解封) ===
@app.route('/internal/unban', methods=['POST'])
def unban_ip():
    if request.remote_addr != '127.0.0.1': return "Access Denied", 403
    
    ip_to_unban = request.form.get('ip')
    if ip_to_unban in PERMANENT_BLACKLIST:
        PERMANENT_BLACKLIST.remove(ip_to_unban) # 清理高速内存
        
    try:
        conn = sqlite3.connect(DB_NAME, timeout=10)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM blacklist WHERE ip = ?", (ip_to_unban,)) # 清理数据库
        conn.commit()
        conn.close()
        print(f"\n[🟢 解封通知] 管理员已通过 SOC 面板手动解封 IP: {ip_to_unban}")
    except: pass
    return "Success"

# === 4. 核心路由与拦截 ===
@app.route('/', defaults={'path': ''}, methods=['GET', 'POST', 'PUT', 'DELETE'])
@app.route('/<path:path>', methods=['GET', 'POST', 'PUT', 'DELETE'])
def waf_proxy(path):
    client_ip = request.headers.get('CF-Connecting-IP') or \
            request.headers.get('X-Forwarded-For', request.remote_addr).split(',')[0].strip()
    
    # 【防线 0：永久黑名单秒杀】
    if client_ip in PERMANENT_BLACKLIST:
        return generate_403_response(client_ip)

    attacker_ua = request.headers.get('User-Agent', 'Unknown/Invisible')

    raw_host = request.headers.get('Host', '')
    request_domain = raw_host.split(':')[0]
    
    current_allowed_domains = get_allowed_domains()
    
    if request_domain not in current_allowed_domains:
        # 记录拦截并报警
        ban_reason = f"Domain Violation: {request_domain}"
        ban_ip_permanently(client_ip, ban_reason)
        save_to_db(client_ip, request.host, "Unauthorized Domain Access", f"Host: {raw_host}", "High", attacker_ua)
        trigger_all_alerts(client_ip, "Unauthorized Domain Access", f"Host: {raw_host}")
        return generate_403_response(client_ip)

    # 【防线 1：DDoS 检测】
    if check_ddos(client_ip):
        ban_ip_permanently(client_ip, "DDoS HTTP Flooding")
        save_to_db(client_ip, request.host, "Application DDoS (CC)", "High-frequency HTTP Flooding", "Critical", attacker_ua)
        trigger_all_alerts(client_ip, "Application DDoS (CC)", "High-frequency HTTP Flooding")
        return generate_403_response(client_ip)

    # 解码伪装 (处理 %20 空格等)
    decoded_url = urllib.parse.unquote(request.url)
    raw_data = request.get_data()
    payload_bytes = decoded_url.encode('utf-8', 'ignore') + raw_data

    # 【防线 2：恶意文件扫描】
    malware_threat = scan_malware(payload_bytes)
    if malware_threat:
        ban_ip_permanently(client_ip, f"File Protection: {malware_threat}")
        save_to_db(client_ip, request.host, "Malware/WebShell", malware_threat, "Critical", attacker_ua)
        trigger_all_alerts(client_ip, "Malware/WebShell", malware_threat)
        return generate_403_response(client_ip)

    # 【防线 3：常规注入检测】
    threat_type = analyze_payload(payload_bytes)
    if threat_type:
        ban_ip_permanently(client_ip, f"Payload Violation: {threat_type}")
        save_to_db(client_ip, request.host, threat_type, payload_bytes, "Critical", attacker_ua)
        trigger_all_alerts(client_ip, threat_type, payload_bytes)
        return generate_403_response(client_ip)

    # 【放行给业务端】
    try:
        # 🌟 实时获取当前设定的后端目标
        current_backend = get_backend_target()
        url = f"{current_backend}/{path}"
        
        resp = requests.request(
            method=request.method, url=url,
            headers={key: value for (key, value) in request.headers if key != 'Host'},
            data=raw_data, cookies=request.cookies, allow_redirects=False,
            timeout=10 # 增加超时保护
        )
        headers = [(name, value) for (name, value) in resp.raw.headers.items()]
        return Response(resp.content, resp.status_code, headers)
    except Exception as e:
        return f"WAF Error: 后端保护目标 {current_backend} 连接失败或已离线", 502

if __name__ == '__main__':
    print("🚀 AntiWall WAF 防御网关已启动 | 监听端口: 8080")
    # 🌟 启动真实世界 OSINT 威胁情报自动同步线程
    intel_thread = threading.Thread(target=sync_global_threat_intel)
    intel_thread.daemon = True 
    intel_thread.start()
    app.run(host='0.0.0.0', port=8080)