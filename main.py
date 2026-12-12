"""
FILE: main.py
Mô tả: Bộ khởi chạy hệ thống tích hợp (Ollama Core 11434 + Proxy 11435 + Streamlit 8501).
"""
import subprocess
import socket
import time
import sys
import os
from dotenv import load_dotenv

load_dotenv()


def _is_port_open(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(1.0)
        return s.connect_ex((host, port)) == 0


def run_system():
    print("🚀 Đang khởi động Hệ thống Dịch vụ công & Guardrail Proxy (OWASP LLM 2026)...")

    env = os.environ.copy()
    ollama_port = int(os.getenv("OLLAMA_PORT", "11434"))
    proxy_port = int(os.getenv("PROXY_PORT", "11435"))
    streamlit_port = int(os.getenv("STREAMLIT_PORT", "8501"))

    env["OLLAMA_HOST"] = f"127.0.0.1:{ollama_port}"
    env["OLLAMA_CORE_URL"] = f"http://127.0.0.1:{ollama_port}"
    env["OLLAMA_KEEP_ALIVE"] = os.getenv("OLLAMA_KEEP_ALIVE", "-1")
    env["AI_JUDGE_MODEL"] = os.getenv("AI_JUDGE_MODEL", "llama3.2:1b")

    ollama_process = None
    if _is_port_open("127.0.0.1", ollama_port):
        print(f"✅ Ollama Core đã sẵn sàng trên cổng {ollama_port}.")
    else:
        ollama_process = subprocess.Popen(["ollama", "serve"], env=env)
        print(f"✅ Đã khởi chạy Ollama Core tại cổng {ollama_port}.")
        time.sleep(2)

    proxy_process = subprocess.Popen([sys.executable, "proxy_server.py"], env=env)
    print(f"✅ AI Guardrail Proxy Server đang chạy tại cổng {proxy_port}.")
    time.sleep(2)

    print(f"✅ Đang mở Streamlit Dashboard tại http://localhost:{streamlit_port} ...")
    try:
        subprocess.run([sys.executable, "-m", "streamlit", "run", "app.py", "--server.port", str(streamlit_port)], env=env)
    except KeyboardInterrupt:
        print("\n🛑 Đang dừng toàn bộ hệ thống...")
        proxy_process.terminate()
        if ollama_process:
            ollama_process.terminate()


if __name__ == "__main__":
    run_system()
