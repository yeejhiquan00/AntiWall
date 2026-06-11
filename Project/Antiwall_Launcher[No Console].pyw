import subprocess
import sys
import time
import os

# ==========================================
# 🌟 新增：环境自检与全自动依赖安装模块
# ==========================================
def check_and_install_dependencies():
    print("[*] 正在进行系统环境自检...")
    
    # 需要检查的第三方核心库
    required_packages = {
        "flask": "Flask",
        "requests": "requests"
    }
    
    for module_name, pip_name in required_packages.items():
        try:
            # 尝试导入该模块
            __import__(module_name)
        except ImportError:
            # 如果导入失败，说明是新电脑没安装，触发自动下载
            print(f"[*] 发现新环境缺失核心组件: {pip_name}，系统正在全自动下载安装 (请保持网络畅通)...")
            try:
                # 调用系统自带的 pip 进行自动安装
                subprocess.check_call([sys.executable, "-m", "pip", "install", pip_name])
                print(f"[+] ✅ {pip_name} 全自动安装成功！")
            except Exception as e:
                print(f"[-] ❌ 自动安装 {pip_name} 失败，请检查网络连接。错误信息: {e}")
                input("按回车键退出...")
                sys.exit(1)
                
    print("[+] ✅ 系统环境自检通过，核心引擎依赖已就绪！\n")


def print_banner():
    banner = """
     █████╗ ███╗   ██╗████████╗██╗██╗    ██╗██████╗ ██╗     ██╗     
    ██╔══██╗████╗  ██║╚══██╔══╝██║██║    ██║██╔══██╗██║     ██║     
    ███████║██╔██╗ ██║   ██║   ██║██║ █╗ ██║███████║██║     ██║     
    ██╔══██║██║╚██╗██║   ██║   ██║██║███╗██║██╔══██║██║     ██║     
    ██║  ██║██║ ╚████║   ██║   ██║╚███╔███╔╝██║  ██║███████╗███████╗
    ╚═╝  ╚═╝╚═╝  ╚═══╝   ╚═╝   ╚═╝ ╚══╝╚══╝ ╚═╝  ╚═╝╚══════╝╚══════╝
    ================================================================
    [+] AntiWall Enterprise Security System - Unified Launcher
    [+] Version: 1.3.0 | Auto-Healing Environment Enabled
    ================================================================
    """
    print(banner)


def start_system():
    print_banner()
    
    # 🌟 在启动核心服务之前，先执行自检和自动安装
    check_and_install_dependencies()
    
    # 确保当前工作目录是脚本所在目录
    os.chdir(os.path.dirname(os.path.abspath(__file__)))

    print("[*] 正在初始化 WAF 防御网关 (端口: 8080)...")
    waf_process = subprocess.Popen([sys.executable, "waf_gateway.py"])
    time.sleep(1)

    print("[*] 正在初始化 SOC 态势感知大屏 (端口: 5000)...")
    soc_process = subprocess.Popen([sys.executable, "web_server.py"])

    print("\n[+] ✅ 系统启动完毕！全部服务已上线。")
    print("[+] 🌍 请访问 SOC 控制台: http://127.0.0.1:5000")
    print("[+] 🛑 按下 [Ctrl + C] 即可一键安全关闭整个系统。\n")

    try:
        waf_process.wait()
        soc_process.wait()
    except KeyboardInterrupt:
        print("\n[!] 收到关闭指令，正在安全关闭 AntiWall 系统...")
        waf_process.terminate()
        soc_process.terminate()
        print("[+] 🛑 系统已完全离线。再见！")

if __name__ == '__main__':
    start_system()