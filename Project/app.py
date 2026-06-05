import sqlite3
import os
import time
from scapy.all import sniff, IP, TCP, Raw, conf, get_if_list
from datetime import datetime
from collections import defaultdict

# === 1. 初始化数据库 ===
def init_db():
    conn = sqlite3.connect('sentinel_data.db')
    cursor = conn.cursor()
    cursor.execute('CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, src_ip TEXT, dst_ip TEXT, attack_type TEXT, payload TEXT, risk_level TEXT)')
    conn.commit()
    conn.close()

# === 2. 防火墙联动 ===
def block_attacker_ip(attacker_ip):
    if attacker_ip == "127.0.0.1": return
    # print(f"[!] 正在下发防火墙指令封禁: {attacker_ip}")
    # os.system(f"iptables -I INPUT -s {attacker_ip} -j DROP")
    print(f"[!] Detect Attack! Recorded to Database:  {attacker_ip}")

# === 3. 数据存证 ===
def save_to_db(src, dst, a_type, payload, level):
    try:
        conn = sqlite3.connect('sentinel_data.db')
        cursor = conn.cursor()
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        cursor.execute('INSERT INTO alerts (timestamp, src_ip, dst_ip, attack_type, payload, risk_level) VALUES (?, ?, ?, ?, ?, ?)', (now, src, dst, a_type, payload, level))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"数据库错误: {e}")

# === 4. 检测逻辑 ===
traffic_monitor = defaultdict(list)

def packet_callback(packet):
    if packet.haslayer(IP):
        # 只要能打印出这一行，说明你的网卡绑定就彻底成功了！
        print(f"[数据流] {packet[IP].src} -> {packet[IP].dst} | 端口: {packet[TCP].dport if packet.haslayer(TCP) else 'Other'}")

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        
        # DDoS 逻辑
        current_time = time.time()
        traffic_monitor[src_ip].append(current_time)
        traffic_monitor[src_ip] = [t for t in traffic_monitor[src_ip] if current_time - t < 5]
        if len(traffic_monitor[src_ip]) > 50:
            print(f"!!! 检测到 DDOS 攻击 来自: {src_ip} !!!")
            save_to_db(src_ip, dst_ip, "DDoS Attack", "Packet Flood", "Critical")
            block_attacker_ip(src_ip)
            traffic_monitor[src_ip] = []

        # SQLi/XSS 逻辑
        if packet.haslayer(Raw):
            try:
                payload = packet[Raw].load.decode('utf-8', errors='ignore').upper()
                # 在 app.py 的内容检测部分修改：
                keywords = {
                    "SQL Injection": ["SELECT", "UNION", "DROP", "OR 1=1"],
                    "XSS": ["<SCRIPT", "ALERT(", "ONERROR="],
                    "RCE Detection": ["WHOAMI", "NET USER", "IPCONFIG", "CMD.EXE", "/BIN/BASH", "SYSTEM(", "EXEC("],
                    "Path Traversal": ["../../", "WINDOWS/SYSTEM32", "BOOT.INI"]
                }
                for attack_type, words in keywords.items():
                    for word in words:
                        if word in payload:
                            print(f"!!! 检测到 {attack_type} !!! 内容: {word}")
                            save_to_db(src_ip, dst_ip, attack_type, payload[:50], "High")
                            block_attacker_ip(src_ip)
                            return
            except:
                pass

# === 5. 启动入口 ===
if __name__ == "__main__":
    init_db()
    print("="*60)
    print("🛡️ Sentinel-Shield V5.2 (Final Stable Version)")
    
    # 定义你要尝试的网卡名称（按优先级排序）
    # 建议直接把那个长名称放在第一位
    my_iface = "enp0s3"
    
    print(f"[*] 正在尝试绑定网卡: {my_iface}")
    print("[*] 正在监听 8080 端口... 请发起攻击测试。")
    print("="*60)
    
    try:
        # 核心修复：只保留一个 sniff，并增加 iface 参数
        # 如果这个名称报错，Scapy 会抛出异常，我们就能抓到它
        sniff(iface=my_iface, filter="port 8080", prn=packet_callback, store=0)
    except Exception as e:
        print(f"\n[!] 启动失败！错误原因: {e}")
        print("[*] 自动切换到默认网卡模式...")
        sniff(filter="port 8080", prn=packet_callback, store=0)
