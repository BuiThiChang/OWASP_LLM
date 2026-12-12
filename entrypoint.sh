#!/bin/bash
set -e

PG_HOST="${POSTGRES_HOST:-db}"
PG_PORT="${POSTGRES_PORT:-5432}"
PRX_PORT="${PROXY_PORT:-11435}"
WEB_PORT="${STREAMLIT_PORT:-8501}"

echo "⏳ [0/2] Đang chờ PostgreSQL (${PG_HOST}:${PG_PORT}) sẵn sàng..."
python -c "
import os, socket, time, sys
host = os.getenv('POSTGRES_HOST', 'db')
port = int(os.getenv('POSTGRES_PORT', '5432'))
for i in range(30):
    try:
        with socket.create_connection((host, port), timeout=1.5):
            print(f'✅ PostgreSQL đã sẵn sàng tại {host}:{port}')
            sys.exit(0)
    except OSError:
        time.sleep(1)
print(f'⚠️ Hết thời gian chờ PostgreSQL ({host}:{port}), tiếp tục khởi chạy...')
"

echo "🚀 [1/2] Đang khởi động AI Guardrail Proxy (Port ${PRX_PORT})..."
python proxy_server.py &

python -c "
import os, socket, time
port = int(os.getenv('PROXY_PORT', '11435'))
for _ in range(15):
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=1.0):
            print(f'✅ Guardrail Proxy đã sẵn sàng tại cổng {port}')
            break
    except OSError:
        time.sleep(1)
"

echo "🚀 [2/2] Đang khởi động Streamlit Dashboard (Port ${WEB_PORT})..."
exec streamlit run app.py --server.port="${WEB_PORT}" --server.address=0.0.0.0 --server.headless=true
