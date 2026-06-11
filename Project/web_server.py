import requests
from flask import Flask, render_template, jsonify, request, session, redirect, url_for
from functools import wraps
import sqlite3
import re
import os
import csv
from io import StringIO
from flask import Response

app = Flask(__name__)
# 🌟 新增：设置 Flask Session 的密钥（用于加密用户登录状态）
app.secret_key = os.urandom(24) 

# === 0. 登录拦截器 (保护伞) ===
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('logged_in'):
            return redirect(url_for('login')) # 没登录就踢回登录页
        return f(*args, **kwargs)
    return decorated_function

# === 1. 解析引擎 (保持不变) ===
def parse_device_fingerprint(ua_string):
    if not ua_string or ua_string == "Unknown/Invisible": return "👻 Ghost Device (Invisible)"
    os_info = "Unknown OS"
    if "Windows NT 10.0" in ua_string: os_info = "Windows 11/10"
    elif "Windows NT 11.0" in ua_string: os_info = "Windows 11"
    elif "Mac OS X" in ua_string: os_info = "macOS"
    elif "Kali" in ua_string: os_info = "🐉 Kali Linux" 
    elif "Linux" in ua_string: os_info = "Linux Server"
    
    browser_info = "Unknown Client"
    if "sqlmap" in ua_string.lower(): browser_info = "⚔️ sqlmap"
    elif "curl" in ua_string.lower(): browser_info = "🤖 curl Command Line"
    elif "Chrome/" in ua_string: browser_info = "Chrome Browser"
    elif "Firefox/" in ua_string: browser_info = "Firefox Browser"
    return f"{os_info} - {browser_info}"

def get_ip_info(ip):
    if ip == "127.0.0.1" or ip.startswith("192.168.") or ip.startswith("172.") or ip.startswith("10."):
        return {"country": "Local Network", "city": "Internal", "isp": "Private LAN", "as": "N/A"}
    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,city,isp,as,query"
        response = requests.get(url, timeout=3)
        data = response.json()
        if data['status'] == 'success': return data
    except: pass
    return {"country": "Unknown", "city": "Unknown", "isp": "Unknown", "as": "Unknown"}

# === 2. 数据库读写 ===
def init_settings():
    conn = sqlite3.connect('sentinel_data.db')
    cursor = conn.cursor()
    cursor.execute('''CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)''')
    
    # 🌟 新增：默认管理员密码为 admin123
    defaults = {
        "admin_password": "admin123", 
        "backend_target": "127.0.0.1:5051", # 🌟 新增：默认监控目标
        "discord_url": "", "teams_url": "", "gmail_sender": "", 
        "gmail_pwd": "", "receiver_email": "", "allowed_domains": "127.0.0.1, localhost",
        "google_chat_url": "", 
        "ms_tenant_id": "", 
        "ms_client_id": "", 
        "ms_client_secret": "", 
        "ms_sender_email": ""
    }
    for k, v in defaults.items():
        cursor.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, v))
    conn.commit()
    conn.close()

init_settings()

def get_db_data(limit=None):
    try:
        conn = sqlite3.connect('sentinel_data.db')
        cursor = conn.cursor()
        cursor.execute('''CREATE TABLE IF NOT EXISTS alerts 
                          (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, src_ip TEXT, dst_ip TEXT, attack_type TEXT, payload TEXT, risk_level TEXT, user_agent TEXT)''')
        query = "SELECT id, timestamp, src_ip, dst_ip, attack_type, payload, risk_level, user_agent FROM alerts ORDER BY id DESC"
        if limit: query += f" LIMIT {limit}"
        cursor.execute(query)
        rows = cursor.fetchall()
        cursor.execute("SELECT attack_type, COUNT(*) FROM alerts GROUP BY attack_type")
        stats = dict(cursor.fetchall())
        conn.close()
        return rows, stats
    except Exception as e:
        return [], {}

# === 3. 页面路由 (🌟 全部加上 @login_required 保护) ===
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        pwd = request.form.get('password')
        conn = sqlite3.connect('sentinel_data.db')
        cursor = conn.cursor()
        cursor.execute("SELECT value FROM settings WHERE key='admin_password'")
        real_pwd = cursor.fetchone()[0]
        conn.close()
        
        if pwd == real_pwd:
            session['logged_in'] = True
            return redirect(url_for('index'))
        else:
            return render_template('login.html', error="Invalid Access Code!")
    return render_template('login.html', error=None)

@app.route('/logout')
def logout():
    session.pop('logged_in', None)
    return redirect(url_for('login'))

@app.route('/')
@login_required
def index():
    alerts, stats = get_db_data(limit=15)
    return render_template('index.html', alerts=alerts, stats=stats)

@app.route('/history')
@login_required
def history():
    all_alerts, _ = get_db_data()
    return render_template('history.html', alerts=all_alerts)

@app.route('/settings')
@login_required
def settings_page():
    return render_template('settings.html')

# === 4. API 接口 ===
@app.route('/api/updates')
@login_required
def api_updates():
    alerts, stats = get_db_data(limit=15)
    return jsonify({"alerts": alerts, "stats": stats, "total": sum(stats.values())})

# === 🌟 新增：企业级一键导出 CSV 审计报告 API ===
# === 🌟 升级版：企业级详细安全审计报告 API (修复乱码与字段) ===
# === 🌟 升级版：支持时间区间筛选的 CSV 导出 API ===
@app.route('/api/export_csv')
@login_required
def export_csv():
    # 获取前端传来的开始和结束时间
    start_date = request.args.get('start')
    end_date = request.args.get('end')

    conn = sqlite3.connect('sentinel_data.db')
    cursor = conn.cursor()

    # 动态构建 SQL 查询语句
    if start_date and end_date:
        # 如果有时间区间，按时间区间查询
        query = "SELECT id, timestamp, src_ip, dst_ip, attack_type, risk_level, user_agent, payload FROM alerts WHERE timestamp >= ? AND timestamp <= ? ORDER BY id DESC"
        cursor.execute(query, (start_date, end_date))
        filename = f"AntiWall_Report_{start_date[:10]}_to_{end_date[:10]}.csv"
    else:
        # 如果没有选时间，默认导出全部
        query = "SELECT id, timestamp, src_ip, dst_ip, attack_type, risk_level, user_agent, payload FROM alerts ORDER BY id DESC"
        cursor.execute(query)
        filename = "AntiWall_SOC_Full_Report.csv"

    rows = cursor.fetchall()
    conn.close()

    si = StringIO()
    si.write('\ufeff') # 写入 BOM 解决 Excel 中文乱码
    cw = csv.writer(si)
    cw.writerow(['Alert ID', 'Time (拦截时间)', 'Attacker IP', 'Target IP', 'Threat Type', 'Risk Level', 'Device/User-Agent', 'Payload Snapshot'])
    cw.writerows(rows)

    return Response(
        si.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment;filename={filename}"}
    )

@app.route('/api/details/<int:alert_id>')
@login_required
def alert_details(alert_id):
    conn = sqlite3.connect('sentinel_data.db')
    cursor = conn.cursor()
    cursor.execute("SELECT id, timestamp, src_ip, dst_ip, attack_type, payload, risk_level, user_agent FROM alerts WHERE id = ?", (alert_id,))
    alert = cursor.fetchone()
    conn.close()
    if alert:
        return jsonify({
            "id": alert[0], "time": alert[1], "src_ip": alert[2], "dst_ip": alert[3],
            "type": alert[4], "payload": alert[5], "level": alert[6], 
            "trace_info": get_ip_info(alert[2]),
            "fingerprint": parse_device_fingerprint(alert[7] if alert[7] else ""), "raw_ua": alert[7]
        })
    return jsonify({"error": "Not found"}), 404

@app.route('/api/settings', methods=['GET', 'POST'])
@login_required
def api_settings():
    conn = sqlite3.connect('sentinel_data.db')
    cursor = conn.cursor()
    if request.method == 'POST':
        data = request.json
        # 不允许在这个接口直接改密码
        for k, v in data.items():
            if k != 'admin_password': 
                cursor.execute("UPDATE settings SET value=? WHERE key=?", (v, k))
        conn.commit()
        conn.close()
        return jsonify({"status": "success"})
    
    cursor.execute("SELECT key, value FROM settings WHERE key != 'admin_password'")
    rows = cursor.fetchall()
    conn.close()
    return jsonify(dict(rows))

# 🌟 新增：专门用于修改密码的 API
@app.route('/api/change_password', methods=['POST'])
@login_required
def change_password():
    data = request.json
    old_pwd = data.get('old_password')
    new_pwd = data.get('new_password')
    
    conn = sqlite3.connect('sentinel_data.db')
    cursor = conn.cursor()
    cursor.execute("SELECT value FROM settings WHERE key='admin_password'")
    real_pwd = cursor.fetchone()[0]
    
    if old_pwd != real_pwd:
        conn.close()
        return jsonify({"status": "error", "message": "Incorrect current password!"}), 403
        
    cursor.execute("UPDATE settings SET value=? WHERE key='admin_password'", (new_pwd,))
    conn.commit()
    conn.close()
    return jsonify({"status": "success", "message": "Password updated successfully!"})

@app.route('/api/blacklist', methods=['GET'])
@login_required
def api_blacklist():
    conn = sqlite3.connect('sentinel_data.db')
    cursor = conn.cursor()
    cursor.execute('''CREATE TABLE IF NOT EXISTS blacklist (ip TEXT PRIMARY KEY, reason TEXT, timestamp TEXT)''')
    cursor.execute("SELECT ip, reason, timestamp FROM blacklist ORDER BY timestamp DESC")
    rows = cursor.fetchall()
    conn.close()
    return jsonify([{"ip": r[0], "reason": r[1], "time": r[2]} for r in rows])

@app.route('/api/unban', methods=['POST'])
@login_required
def api_unban():
    ip = request.json.get('ip')
    
    # 🌟 修复 1：SOC 大屏亲自下场，直接强制从数据库删除该 IP！
    try:
        conn = sqlite3.connect('sentinel_data.db', timeout=5)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM blacklist WHERE ip = ?", (ip,))
        conn.commit()
        conn.close()
        print(f"[SOC 强制指令] 已从数据库物理抹除黑名单 IP: {ip}")
    except Exception as e:
        print(f"[SOC 删库失败] 错误信息: {e}")

    # 🌟 修复 2：数据库删完后，再通过内部 API 呼叫 WAF，让它把高速内存里的拦截也撤销
    try: 
        requests.post("http://127.0.0.1:8080/internal/unban", data={"ip": ip}, timeout=2)
    except Exception as e: 
        print(f"[警告] WAF 内存同步失败 (可能已离线): {e}")
        
    return jsonify({"status": "success"})

if __name__ == '__main__':
    print("📊 AntiWall SOC 面板启动 | 访问 http://127.0.0.1:5000")
    app.run(debug=True, port=5000)