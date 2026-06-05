#!/bin/bash

echo "=================================================="
echo "🚀 Ready to starup AntiWall Web Firewall and SOC Dashboard Center"
echo "=================================================="

# 核心指令：使用 nohup 和 & 让程序在后台静默运行，并把所有的日志（包括报错）写进文件里
nohup python3 antiwall_launcher.py > antiwall_system.log 2>&1 &

echo "[+] ✅ 系统已成功进入后台静默运行模式！"
echo "[+] 📝 所有的运行日志（拦截记录、访问信息）将被实时写入到同目录下的 antiwall_system.log 文件中。"
echo "[+] 🌍 就算你现在关掉这个终端窗口，防火墙依然会继续工作！"