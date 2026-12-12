FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Cài đặt công cụ hệ thống và Tesseract OCR (vie + eng + osd)
RUN apt-get update && apt-get install -y --no-install-recommends \
    tesseract-ocr \
    tesseract-ocr-vie \
    tesseract-ocr-eng \
    tesseract-ocr-osd \
    libpq-dev \
    gcc \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy và cài đặt thư viện Python
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy mã nguồn sạch (đã lọc bởi .dockerignore)
COPY . .

# Chuẩn hóa định dạng dòng LF và phân quyền thực thi cho entrypoint.sh
RUN sed -i 's/\r$//' entrypoint.sh && chmod +x entrypoint.sh

# Mở các cổng: 8501 (Streamlit Web), 11435 (Proxy Firewall)
EXPOSE 8501 11435

HEALTHCHECK --interval=30s --timeout=10s --start-period=25s --retries=3 \
    CMD curl -fsS http://127.0.0.1:11435/api/version >/dev/null && curl -fsS http://127.0.0.1:8501/_stcore/health >/dev/null || exit 1

CMD ["./entrypoint.sh"]
