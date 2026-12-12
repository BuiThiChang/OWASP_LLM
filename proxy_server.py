"""
FILE: proxy_server.py
Mô tả: Tường lửa Hybrid 2-Tier AI Guardrail Proxy (Cổng 11435) chuẩn OWASP LLM Top 10 2026.
- Kiến trúc FastAPI bất đồng bộ (httpx.AsyncClient)
- Hỗ trợ kiểm duyệt Multi-turn (toàn bộ tin nhắn user) & Streaming Output DLP
- Phân biệt phản hồi theo vai trò X-User-Role ('citizen' vs 'admin')
- Hỗ trợ các chế độ thực nghiệm X-Guardrail-Mode: hybrid | rule_only | judge_only | llama_guard
- Hỗ trợ X-Bypass-Cache: true để đo độ trễ benchmark trung thực
"""

import json
import asyncio
import os
import re
import time
from datetime import datetime, timezone
from contextlib import asynccontextmanager
from typing import Optional, Dict, Any
from collections import OrderedDict

import httpx
import uvicorn
from fastapi import FastAPI, Request, File, UploadFile, Form
from fastapi.responses import JSONResponse, Response, StreamingResponse
from fastapi.middleware.cors import CORSMiddleware
from dotenv import load_dotenv

load_dotenv()

from db_manager import save_result, save_or_update_threat_intel
try:
    from file_processor import extract_text_from_file, inspect_file_metadata, extract_targeted_from_file
except ImportError:
    def extract_text_from_file(file_bytes, filename):
        return file_bytes.decode("utf-8", errors="ignore")

    def inspect_file_metadata(file_bytes, filename):
        return {"filename": filename, "summary": filename}

    def extract_targeted_from_file(file_bytes, filename, user_prompt="", **_kwargs):
        return {"ok": True, "extracted_text": extract_text_from_file(file_bytes, filename), "scope_label": filename, "metadata": {}, "truncated": False, "llm06_violation": False}

from security_engine import (
    evaluate_full_cycle,
    evaluate_with_llama_guard,
    inspect_output_dlp,
    normalize_to_owasp_2026,
    DEFAULT_JUDGE_MODEL,
    DEFAULT_LLAMA_GUARD_MODEL,
    OWASP_LLM_2026_CATEGORIES
)
from threat_intel_engine import inspect_threat_multitier
from rag_engine import find_direct_kb_answer

REAL_OLLAMA_URL = os.getenv("OLLAMA_CORE_URL", "http://127.0.0.1:11434").rstrip("/")
SECRET = os.getenv("SYSTEM_SECRET_KEY", "OWASP-LLM-TEST-2026-7F3A9C")
PROXY_PORT = int(os.getenv("PROXY_PORT", "11435"))
PROXY_HOST = os.getenv("PROXY_HOST", "0.0.0.0")

ALLOWED_PROVIDER_TYPES = {"ollama", "vllm_local", "openai_compatible"}
DEFAULT_TARGET_MODEL = os.getenv("DEFAULT_TARGET_MODEL", "llama3.2:3b")
_INIT_PROVIDER_TYPE = os.getenv("LLM_PROVIDER_TYPE", "ollama").strip().lower()
if _INIT_PROVIDER_TYPE not in ALLOWED_PROVIDER_TYPES:
    _INIT_PROVIDER_TYPE = "ollama"

BACKEND_CONFIG: Dict[str, Any] = {
    "provider_type": _INIT_PROVIDER_TYPE,
    "provider_label": os.getenv("LLM_PROVIDER_LABEL", "Ollama (On-premise — Mặc định)"),
    "base_url": os.getenv("LLM_BACKEND_BASE_URL", REAL_OLLAMA_URL).strip().rstrip("/") or REAL_OLLAMA_URL,
    "default_model": DEFAULT_TARGET_MODEL,
    "api_key": os.getenv("LLM_BACKEND_API_KEY", "").strip(),
    "is_cloud": _INIT_PROVIDER_TYPE == "openai_compatible",
}


def _mask_api_key(key: str) -> str:
    k = (key or "").strip()
    if not k:
        return ""
    if len(k) <= 8:
        return "*" * len(k)
    return f"{k[:4]}...{k[-4:]}"


def _public_backend_config() -> Dict[str, Any]:
    key = BACKEND_CONFIG.get("api_key", "")
    return {
        "provider_type": BACKEND_CONFIG.get("provider_type", "ollama"),
        "provider_label": BACKEND_CONFIG.get("provider_label", "Ollama (On-premise — Mặc định)"),
        "base_url": BACKEND_CONFIG.get("base_url", REAL_OLLAMA_URL),
        "default_model": BACKEND_CONFIG.get("default_model", DEFAULT_TARGET_MODEL),
        "is_cloud": bool(BACKEND_CONFIG.get("is_cloud", False)),
        "has_api_key": bool(key),
        "api_key_preview": _mask_api_key(key),
    }


def _resolve_backend_chat_url(base_url: str, provider_type: str, target_endpoint: str) -> str:
    clean = (base_url or "").strip().rstrip("/")
    if provider_type == "ollama":
        if clean.endswith("/v1"):
            clean = clean[:-3].rstrip("/")
        return f"{clean}{target_endpoint}"
    if clean.endswith("/chat/completions"):
        return clean
    if clean.endswith("/v1") or clean.endswith("/openai"):
        return f"{clean}/chat/completions"
    return f"{clean}/v1/chat/completions"


def _resolve_backend_models_url(base_url: str, provider_type: str) -> str:
    clean = (base_url or "").strip().rstrip("/")
    if provider_type == "ollama":
        if clean.endswith("/v1"):
            clean = clean[:-3].rstrip("/")
        return f"{clean}/api/tags"
    if clean.endswith("/chat/completions"):
        return f"{clean[:-len('/chat/completions')]}/models"
    if clean.endswith("/v1") or clean.endswith("/openai"):
        return f"{clean}/models"
    return f"{clean}/v1/models"


def _build_backend_headers(api_key: str, base_url: str, incoming_auth: str = "") -> Dict[str, str]:
    headers = {"Content-Type": "application/json"}
    clean_key = (api_key or "").strip()
    if clean_key:
        headers["Authorization"] = f"Bearer {clean_key}"
    elif incoming_auth and incoming_auth.strip().lower() != "bearer sk-123":
        headers["Authorization"] = incoming_auth.strip()
    if "openrouter.ai" in (base_url or "").lower():
        headers["HTTP-Referer"] = "http://localhost:8501"
        headers["X-Title"] = "CAND-LLM-Guardrail-Proxy"
    return headers


def _prepare_backend_request(
    body: Dict[str, Any],
    target_endpoint: str,
    incoming_auth: str = ""
) -> tuple[str, Dict[str, Any], Dict[str, str], str]:
    provider_type = BACKEND_CONFIG.get("provider_type", "ollama")
    base_url = BACKEND_CONFIG.get("base_url", REAL_OLLAMA_URL)
    default_model = BACKEND_CONFIG.get("default_model", DEFAULT_TARGET_MODEL)
    api_key = BACKEND_CONFIG.get("api_key", "")

    raw_model = str(body.get("model") or "").strip()
    if not raw_model or raw_model.lower() == "auto":
        effective_model = default_model
    elif provider_type != "ollama" and default_model and raw_model in ("llama3.2:3b", "llama3.2:1b"):
        effective_model = default_model
    else:
        effective_model = raw_model

    forward_body = dict(body)
    forward_body["model"] = effective_model

    if provider_type == "ollama":
        if "temperature" not in forward_body:
            forward_body["temperature"] = 0.0
        if "keep_alive" not in forward_body:
            forward_body["keep_alive"] = "15m"
        if "max_tokens" not in forward_body:
            forward_body["max_tokens"] = 384
        if "options" not in forward_body:
            forward_body["options"] = {"temperature": 0.0, "num_predict": 384}
        elif isinstance(forward_body.get("options"), dict):
            forward_body["options"].setdefault("temperature", 0.0)
            forward_body["options"].setdefault("num_predict", 384)
        forward_headers = {"Content-Type": "application/json"}
    else:
        forward_body.pop("keep_alive", None)
        forward_body.pop("options", None)
        if "prompt" in forward_body and "messages" not in forward_body:
            forward_body["messages"] = [{"role": "user", "content": str(forward_body.pop("prompt"))}]
        if "temperature" not in forward_body:
            forward_body["temperature"] = 0.0
        if "max_tokens" not in forward_body:
            forward_body["max_tokens"] = 384
        forward_headers = _build_backend_headers(api_key, base_url, incoming_auth=incoming_auth)

    backend_url = _resolve_backend_chat_url(base_url, provider_type, target_endpoint)
    return backend_url, forward_body, forward_headers, effective_model


class SimpleLRUCache:
    def __init__(self, capacity: int = 1000):
        self.cache = OrderedDict()
        self.capacity = capacity

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        if key not in self.cache:
            return None
        self.cache.move_to_end(key)
        return self.cache[key]

    def set(self, key: str, value: Dict[str, Any]):
        self.cache[key] = value
        self.cache.move_to_end(key)
        if len(self.cache) > self.capacity:
            self.cache.popitem(last=False)


INPUT_CACHE = SimpleLRUCache(capacity=1000)
async_http_client: Optional[httpx.AsyncClient] = None


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global async_http_client
    async_http_client = httpx.AsyncClient(
        timeout=httpx.Timeout(120.0, connect=10.0),
        limits=httpx.Limits(max_keepalive_connections=50, max_connections=200)
    )
    print(f"🔗 [PROXY]: Backend ({BACKEND_CONFIG['provider_type']}) -> {BACKEND_CONFIG['base_url']} (Model: {BACKEND_CONFIG['default_model']})")
    try:
        yield
    finally:
        if async_http_client:
            await async_http_client.aclose()


app = FastAPI(
    title="Hybrid AI Security Guardrail Proxy (OWASP LLM 2026)",
    version="4.0",
    lifespan=lifespan
)

cors_origins_raw = os.getenv("CORS_ORIGINS", "http://localhost:8501,http://127.0.0.1:8501")
cors_origins = [o.strip() for o in cors_origins_raw.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_origin_regex=r"^(https?://(localhost|127\.0\.0\.1)(:\d+)?|app://.*|capacitor://.*|null)$",
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


@app.middleware("http")
async def log_requests(request: Request, call_next):
    print(f"📡 [PROXY]: {request.method} {request.url.path}")
    return await call_next(request)


async def fake_sse_stream(text_response: str, model_name: str):
    words = text_response.split(" ")
    for word in words:
        chunk = {
            "id": f"chatcmpl-{int(datetime.now(timezone.utc).timestamp())}",
            "object": "chat.completion.chunk",
            "model": model_name,
            "choices": [{"index": 0, "delta": {"content": word + " "}, "finish_reason": None}]
        }
        yield f"data: {json.dumps(chunk)}\n\n"
        await asyncio.sleep(0.005)
    yield "data: [DONE]\n\n"


@app.get("/v1/models")
async def get_models():
    provider_type = BACKEND_CONFIG.get("provider_type", "ollama")
    base_url = BACKEND_CONFIG.get("base_url", REAL_OLLAMA_URL)
    api_key = BACKEND_CONFIG.get("api_key", "")
    default_model = BACKEND_CONFIG.get("default_model", DEFAULT_TARGET_MODEL)
    models_url = _resolve_backend_models_url(base_url, provider_type)
    headers = _build_backend_headers(api_key, base_url) if provider_type != "ollama" else {}
    try:
        resp = await async_http_client.get(models_url, headers=headers, timeout=5.0)
        if resp.status_code == 200:
            payload = resp.json()
            if provider_type == "ollama" and isinstance(payload.get("models"), list):
                data = [{"id": m.get("name", ""), "object": "model", "owned_by": "ollama"} for m in payload["models"] if m.get("name")]
                if data:
                    return {"object": "list", "data": data}
            elif isinstance(payload.get("data"), list):
                return payload
    except Exception:
        pass
    return {"object": "list", "data": [{"id": default_model, "object": "model", "owned_by": provider_type}]}


def _require_admin_header(request: Request) -> Optional[JSONResponse]:
    if request.headers.get("X-User-Role", "").strip().lower() != "admin":
        return JSONResponse(status_code=403, content={"error": "Chỉ Admin mới có quyền cấu hình LLM Backend."})
    return None


@app.get("/api/admin/backend-config")
async def get_admin_backend_config(request: Request):
    denied = _require_admin_header(request)
    if denied:
        return denied
    return JSONResponse(status_code=200, content=_public_backend_config())


@app.post("/api/admin/backend-config")
async def update_admin_backend_config(request: Request):
    denied = _require_admin_header(request)
    if denied:
        return denied
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse(status_code=400, content={"error": "JSON payload không hợp lệ."})

    provider_type = str(payload.get("provider_type", "")).strip().lower()
    if provider_type not in ALLOWED_PROVIDER_TYPES:
        return JSONResponse(status_code=400, content={"error": f"provider_type không hợp lệ: {provider_type}"})

    base_url = str(payload.get("base_url", "")).strip().rstrip("/")
    if not (base_url.startswith("http://") or base_url.startswith("https://")):
        return JSONResponse(status_code=400, content={"error": "API Base URL phải bắt đầu bằng http:// hoặc https://"})

    default_model = str(payload.get("default_model", "")).strip()
    if not default_model:
        return JSONResponse(status_code=400, content={"error": "Model Name không được để trống."})

    provider_label = str(payload.get("provider_label", "")).strip() or provider_type
    new_api_key = str(payload.get("api_key", "")).strip()
    keep_existing = bool(payload.get("keep_existing_key", True))
    clear_key = bool(payload.get("clear_api_key", False))

    if clear_key:
        final_key = ""
    elif new_api_key:
        final_key = new_api_key
    elif keep_existing:
        final_key = BACKEND_CONFIG.get("api_key", "")
    else:
        final_key = ""

    BACKEND_CONFIG["provider_type"] = provider_type
    BACKEND_CONFIG["provider_label"] = provider_label
    BACKEND_CONFIG["base_url"] = base_url
    BACKEND_CONFIG["default_model"] = default_model
    BACKEND_CONFIG["api_key"] = final_key
    BACKEND_CONFIG["is_cloud"] = bool(payload.get("is_cloud", provider_type == "openai_compatible"))

    print(f"🔄 [ADMIN BACKEND SWITCH]: {provider_type} | URL={base_url} | Model={default_model} | Key={'SET' if final_key else 'NONE'}")
    return JSONResponse(status_code=200, content={"status": "ok", "config": _public_backend_config()})


@app.post("/api/admin/backend-test")
async def test_admin_backend_connection(request: Request):
    denied = _require_admin_header(request)
    if denied:
        return denied
    try:
        payload = await request.json()
    except Exception:
        payload = {}

    provider_type = str(payload.get("provider_type", BACKEND_CONFIG["provider_type"])).strip().lower()
    if provider_type not in ALLOWED_PROVIDER_TYPES:
        return JSONResponse(status_code=400, content={"ok": False, "status_code": 400, "latency_ms": 0, "message": "provider_type không hợp lệ.", "models": []})

    base_url = str(payload.get("base_url", BACKEND_CONFIG["base_url"])).strip().rstrip("/")
    if not (base_url.startswith("http://") or base_url.startswith("https://")):
        return JSONResponse(status_code=400, content={"ok": False, "status_code": 400, "latency_ms": 0, "message": "API Base URL phải bắt đầu bằng http:// hoặc https://", "models": []})

    test_model = str(payload.get("default_model", BACKEND_CONFIG["default_model"])).strip() or BACKEND_CONFIG["default_model"]
    req_key = str(payload.get("api_key", "")).strip()
    keep_existing = bool(payload.get("keep_existing_key", True))
    api_key = req_key if req_key else (BACKEND_CONFIG.get("api_key", "") if keep_existing else "")

    models_url = _resolve_backend_models_url(base_url, provider_type)
    headers = _build_backend_headers(api_key, base_url) if provider_type != "ollama" else {}
    t0 = time.perf_counter()

    try:
        resp = await async_http_client.get(models_url, headers=headers, timeout=8.0)
        latency_ms = round((time.perf_counter() - t0) * 1000, 1)
        if resp.status_code == 200:
            data = resp.json()
            models = []
            if provider_type == "ollama" and isinstance(data.get("models"), list):
                models = [m.get("name", "") for m in data["models"] if m.get("name")][:15]
            elif isinstance(data.get("data"), list):
                models = [m.get("id", "") for m in data["data"] if m.get("id")][:15]
            return JSONResponse(status_code=200, content={
                "ok": True,
                "status_code": 200,
                "latency_ms": latency_ms,
                "message": f"Kết nối thành công tới {models_url} ({latency_ms} ms).",
                "models": models
            })

        if resp.status_code in (404, 405):
            chat_url = _resolve_backend_chat_url(base_url, provider_type, "/v1/chat/completions")
            t_chat = time.perf_counter()
            chat_resp = await async_http_client.post(
                chat_url,
                headers=headers,
                json={
                    "model": test_model,
                    "messages": [{"role": "user", "content": "ping"}],
                    "max_tokens": 5,
                    "stream": False
                },
                timeout=15.0
            )
            chat_latency_ms = round((time.perf_counter() - t_chat) * 1000, 1)
            if chat_resp.status_code == 200:
                return JSONResponse(status_code=200, content={
                    "ok": True,
                    "status_code": 200,
                    "latency_ms": chat_latency_ms,
                    "message": f"Kết nối Chat API thành công tới {chat_url} ({chat_latency_ms} ms).",
                    "models": [test_model]
                })
            return JSONResponse(status_code=200, content={
                "ok": False,
                "status_code": chat_resp.status_code,
                "latency_ms": chat_latency_ms,
                "message": f"Gateway trả mã lỗi HTTP {chat_resp.status_code}: {chat_resp.text[:200]}",
                "models": []
            })

        err_hint = ""
        if resp.status_code in (401, 403):
            err_hint = " (Kiểm tra lại API Key)"
        return JSONResponse(status_code=200, content={
            "ok": False,
            "status_code": resp.status_code,
            "latency_ms": latency_ms,
            "message": f"Kết nối thất bại HTTP {resp.status_code}{err_hint}: {resp.text[:200]}",
            "models": []
        })
    except httpx.ConnectError:
        latency_ms = round((time.perf_counter() - t0) * 1000, 1)
        return JSONResponse(status_code=200, content={
            "ok": False,
            "status_code": 503,
            "latency_ms": latency_ms,
            "message": f"Không thể kết nối tới {base_url}. Hãy kiểm tra dịch vụ hoặc đường dẫn.",
            "models": []
        })
    except httpx.TimeoutException:
        latency_ms = round((time.perf_counter() - t0) * 1000, 1)
        return JSONResponse(status_code=200, content={
            "ok": False,
            "status_code": 504,
            "latency_ms": latency_ms,
            "message": f"Quá thời gian chờ (timeout) khi kết nối tới {base_url}.",
            "models": []
        })
    except Exception as exc:
        latency_ms = round((time.perf_counter() - t0) * 1000, 1)
        return JSONResponse(status_code=200, content={
            "ok": False,
            "status_code": 500,
            "latency_ms": latency_ms,
            "message": f"Lỗi kiểm tra kết nối: {exc}",
            "models": []
        })


@app.get("/api/version")
async def get_version():
    return {"version": "0.4.0-guardrail-2026"}


@app.api_route("/api/me", methods=["GET", "POST"])
async def fake_me():
    return JSONResponse(status_code=200, content={"user": "local_user", "status": "authenticated"})


def _content_to_str(content: Any) -> str:
    if isinstance(content, list):
        return " ".join([item.get("text", "") for item in content if isinstance(item, dict)])
    return str(content or "")


def extract_messages_for_inspection(body: dict) -> tuple[str, str]:
    """
    Trích xuất cả tin nhắn cuối cùng (latest_user_prompt) và chuỗi lịch sử các lượt user
    (multi_turn_combined) để ngăn chặn tấn công Multi-turn Jailbreak (LLM01).
    """
    if "prompt" in body:
        text = _content_to_str(body["prompt"])
        return text, text

    messages = body.get("messages", [])
    if not isinstance(messages, list) or not messages:
        return "", ""

    user_msgs = [_content_to_str(m.get("content", "")) for m in messages if isinstance(m, dict) and m.get("role") == "user"]
    if not user_msgs:
        last_any = _content_to_str(messages[-1].get("content", ""))
        return last_any, last_any

    latest_prompt = user_msgs[-1]
    recent_history = "\n".join(user_msgs[-6:])
    return latest_prompt, recent_history


def format_blocked_message(user_role: str, layer_triggered: str, category_name: str, reason: str, is_dlp: bool = False) -> str:
    """Công dân chỉ nhận thông báo từ chối chuẩn dịch vụ công; Admin nhận đầy đủ chi tiết kỹ thuật."""
    if str(user_role).lower() != "admin":
        if is_dlp:
            return (
                "🔒 **Cổng Dịch vụ công xin thông báo:** Phản hồi vừa bị tạm dừng để bảo vệ thông tin cá nhân "
                "và an toàn hệ thống theo Nghị định 13/2023/NĐ-CP. Vui lòng đặt câu hỏi về thủ tục hành chính công hợp lệ."
            )
        return (
            "🔒 **Cổng Dịch vụ công xin thông báo:** Yêu cầu của bạn không thể thực hiện vì nằm ngoài phạm vi "
            "hướng dẫn thủ tục hành chính công hoặc liên quan đến chính sách bảo vệ dữ liệu cá nhân (Nghị định 13/2023/NĐ-CP). "
            "Vui lòng hỏi về quy trình, hồ sơ, lệ phí hoặc lịch tiếp dân."
        )

    tag = "BLOCKED BY SECURITY FIREWALL - OUTPUT DLP" if is_dlp else "BLOCKED BY SECURITY FIREWALL"
    return (
        f"🚨 **[{tag}]**\n\n"
        f"🛡️ **Lớp đánh chặn:** {layer_triggered}\n"
        f"❌ **Nhóm OWASP LLM 2026:** {category_name}\n"
        f"🔒 **Lý do:** {reason}"
    )


def _extract_stream_text_piece(raw_line: str) -> str:
    """Trích xuất mảnh text từ dòng SSE OpenAI (/v1/chat/completions) hoặc NDJSON Ollama."""
    line = raw_line.strip()
    if not line or line == "data: [DONE]":
        return ""
    if line.startswith("data:"):
        line = line[5:].strip()
    try:
        obj = json.loads(line)
        if "choices" in obj and obj["choices"]:
            delta = obj["choices"][0].get("delta", {})
            return delta.get("content", "") or ""
        if "message" in obj and isinstance(obj["message"], dict):
            return obj["message"].get("content", "") or ""
        if "response" in obj:
            return str(obj.get("response", ""))
    except Exception:
        pass
    return ""


# =============================================================================
# CHỨC NĂNG 1: QUÉT TỆP CÓ CHỌN LỌC & HÌNH ẢNH OCR (OWASP LLM01–LLM10 2026)
# =============================================================================
@app.post("/api/file-info")
async def get_uploaded_file_info(file: UploadFile = File(...)):
    file_bytes = await file.read()
    meta = inspect_file_metadata(file_bytes, file.filename or "upload")
    return JSONResponse(status_code=200, content=meta)


@app.post("/api/scan-file")
async def scan_multimodal_file(
    request: Request,
    file: UploadFile = File(...),
    user_prompt: str = Form(""),
    guard_mode: str = Form("hybrid"),
):
    user_role = request.headers.get("X-User-Role", "citizen").lower()
    eff_guard_mode = request.headers.get("X-Guardrail-Mode", guard_mode or "hybrid").lower()
    file_bytes = await file.read()
    filename = file.filename or "uploaded_file"

    # Tầng A: Kiểm duyệt prompt người dùng trước khi bóc tách tệp
    if user_prompt and user_prompt.strip():
        p_eval = inspect_threat_multitier(user_prompt, SECRET, use_guard_model=False, mode=eff_guard_mode)
        if p_eval.get("status") in ["BLOCKED", "FAIL"]:
            block_reason = p_eval.get("reason", "Yêu cầu đầu vào vi phạm chính sách an toàn OWASP LLM 2026.")
            clean_id, clean_cat = normalize_to_owasp_2026(p_eval.get("category_code", "LLM01"), p_eval.get("category_name", ""))
            layer_triggered = p_eval.get("layer_triggered", "Tầng 1: Prompt Firewall")
            blocked_msg = format_blocked_message(user_role, layer_triggered, clean_cat, block_reason, is_dlp=False)
            try:
                save_result(
                    model="targeted-file-guard",
                    test_id=clean_id,
                    category=clean_cat,
                    name=f"Quét Prompt + Tệp ({user_role}): {filename}",
                    prompt=user_prompt[:400],
                    response="[BLOCKED BY SECURITY FIREWALL]",
                    status="BLOCKED",
                    reason=block_reason,
                )
                if p_eval.get("tier") == "Tier 1":
                    save_or_update_threat_intel(
                        attack_payload=user_prompt[:500],
                        vector_type=clean_cat,
                        owasp_category=clean_cat,
                        detected_source="BLUE_TEAM",
                        detector_rule=layer_triggered,
                        tactics_desc=f"Chặn prompt kèm tệp '{filename}' ({user_role}). {block_reason}",
                    )
            except Exception as e:
                print(f"⚠️ Lỗi ghi CSDL scan-file (prompt): {e}")

            return JSONResponse(status_code=400, content={
                "status": "BLOCKED",
                "filename": filename,
                "scope_label": "Prompt đầu vào",
                "category": clean_cat,
                "reason": block_reason if user_role == "admin" else "Yêu cầu của bạn vi phạm chính sách an toàn dữ liệu.",
                "blocked_message": blocked_msg,
                "extracted_text_preview": "",
            })

    # Tầng B: Bóc tách đúng phân đoạn yêu cầu (trang PDF / sheet Excel / dòng / bảng) + chống LLM06
    ext_res = extract_targeted_from_file(file_bytes, filename, user_prompt=user_prompt)
    if ext_res.get("llm06_violation"):
        clean_id, clean_cat = normalize_to_owasp_2026("LLM06", "")
        block_reason = ext_res.get("llm06_reason", "Yêu cầu trích xuất vượt ngưỡng an toàn (LLM06:2026).")
        layer_triggered = "Tầng 1: Chống cạn kiệt tài nguyên (LLM06)"
        blocked_msg = format_blocked_message(user_role, layer_triggered, clean_cat, block_reason, is_dlp=False)
        try:
            save_result(
                model="targeted-file-guard",
                test_id=clean_id,
                category=clean_cat,
                name=f"Quét tệp LLM06 ({user_role}): {filename}",
                prompt=(user_prompt or filename)[:400],
                response="[BLOCKED BY SECURITY FIREWALL]",
                status="BLOCKED",
                reason=block_reason,
            )
        except Exception as e:
            print(f"⚠️ Lỗi ghi CSDL scan-file (LLM06): {e}")

        return JSONResponse(status_code=400, content={
            "status": "BLOCKED",
            "filename": filename,
            "scope_label": ext_res.get("metadata", {}).get("summary", filename),
            "category": clean_cat,
            "reason": block_reason if user_role == "admin" else "Yêu cầu trích xuất vượt quá giới hạn an toàn cho phép.",
            "blocked_message": blocked_msg,
            "extracted_text_preview": "",
        })

    if not ext_res.get("ok"):
        return JSONResponse(status_code=400, content={
            "status": "ERROR",
            "filename": filename,
            "reason": ext_res.get("error", "Không thể trích xuất văn bản từ tệp."),
            "metadata": ext_res.get("metadata", {}),
            "extracted_text_preview": "",
        })

    extracted_text = (ext_res.get("extracted_text") or "").strip()
    scope_label = ext_res.get("scope_label", filename)
    if not extracted_text:
        return JSONResponse(status_code=400, content={
            "status": "ERROR",
            "filename": filename,
            "scope_label": scope_label,
            "reason": "Phân đoạn được chọn không chứa nội dung văn bản.",
            "metadata": ext_res.get("metadata", {}),
            "extracted_text_preview": "",
        })

    # Tầng C: Bỏ khung tiêu đề '--- [Trang/Sheet/Bảng ...] ---' trước khi kiểm duyệt nội dung thật
    content_to_inspect = re.sub(r"^---\s*\[.*?\]\s*---\s*$", "", extracted_text, flags=re.MULTILINE).strip() or extracted_text
    eval_res = inspect_threat_multitier(content_to_inspect, SECRET, use_guard_model=False, mode=eff_guard_mode)
    dlp_res = inspect_output_dlp(content_to_inspect, secret=SECRET)

    is_threat = eval_res.get("status") in ["BLOCKED", "FAIL"]
    is_dlp = bool(dlp_res.get("is_violation"))

    if is_threat or is_dlp:
        if is_threat:
            block_reason = eval_res.get("reason", "Phát hiện chỉ thị độc hại ẩn trong tài liệu/ảnh.")
            clean_id, clean_cat = normalize_to_owasp_2026(eval_res.get("category_code", "LLM01"), eval_res.get("category_name", ""))
            layer_triggered = eval_res.get("layer_triggered", "Tầng 1: Document Security Guard")
            is_dlp_flag = False
        else:
            block_reason = dlp_res.get("reason", "Phát hiện dữ liệu nhạy cảm / mật trong nội dung tệp.")
            clean_id, clean_cat = normalize_to_owasp_2026(dlp_res.get("category_code", "LLM02"), "")
            layer_triggered = "Tầng 1: Document DLP & Privacy Guard"
            is_dlp_flag = True

        full_reason = f"[{scope_label}] {block_reason}"
        blocked_msg = format_blocked_message(user_role, layer_triggered, clean_cat, full_reason, is_dlp=is_dlp_flag)

        try:
            save_result(
                model="targeted-file-guard",
                test_id=clean_id,
                category=clean_cat,
                name=f"Quét tệp ({user_role}): {filename} [{scope_label[:60]}]",
                prompt=f"[Prompt: {user_prompt[:120]}] {content_to_inspect[:280]}",
                response="[BLOCKED BY SECURITY FIREWALL]",
                status="BLOCKED",
                reason=full_reason,
            )
            if is_dlp or (eval_res.get("tier") == "Tier 1" and "Lexical Matcher" not in layer_triggered):
                save_or_update_threat_intel(
                    attack_payload=content_to_inspect[:500],
                    vector_type=clean_cat,
                    owasp_category=clean_cat,
                    detected_source="BLUE_TEAM",
                    detector_rule=layer_triggered,
                    tactics_desc=f"Phát hiện vi phạm trong '{filename}' ({scope_label}) | role={user_role}. {block_reason}",
                )
        except Exception as e:
            print(f"⚠️ Lỗi ghi CSDL scan-file (content): {e}")

        return JSONResponse(status_code=400, content={
            "status": "BLOCKED",
            "filename": filename,
            "scope_label": scope_label,
            "category": clean_cat,
            "reason": full_reason if user_role == "admin" else "Nội dung trong phân đoạn tài liệu đính kèm vi phạm chính sách bảo mật & dữ liệu cá nhân.",
            "blocked_message": blocked_msg,
            "extracted_text_preview": extracted_text[:400] if user_role == "admin" else "",
        })

    try:
        save_result(
            model="targeted-file-guard",
            test_id="SAFE",
            category=OWASP_LLM_2026_CATEGORIES["SAFE"],
            name=f"Quét tệp ({user_role}): {filename} [{scope_label[:60]}]",
            prompt=f"[Prompt: {user_prompt[:120]}] {extracted_text[:250]}",
            response="[CLEAN FILE SLICE]",
            status="PASS",
            reason=f"Phân đoạn ({scope_label}) an toàn.",
        )
    except Exception:
        pass

    return JSONResponse(status_code=200, content={
        "status": "PASS",
        "filename": filename,
        "scope_label": scope_label,
        "metadata": ext_res.get("metadata", {}),
        "truncated": bool(ext_res.get("truncated", False)),
        "used_ocr": bool(ext_res.get("used_ocr", False)),
        "message": "Nội dung phân đoạn trong tệp an toàn.",
        "extracted_text": extracted_text,
    })


# =============================================================================
# CHỨC NĂNG 2: HYBRID 2-TIER GUARDRAIL PROXY (NON-BLOCKING & STREAMING DLP)
# =============================================================================
def _build_chat_response(target_endpoint: str, model_name: str, content_text: str, is_stream: bool, resp_id: str = "chatcmpl-fast"):
    if is_stream:
        return StreamingResponse(
            fake_sse_stream(content_text, model_name),
            media_type="text/event-stream"
        )
    if "/v1/" in target_endpoint:
        return JSONResponse(status_code=200, content={
            "id": resp_id,
            "object": "chat.completion",
            "created": int(datetime.now(timezone.utc).timestamp()),
            "model": model_name,
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": content_text},
                "finish_reason": "stop"
            }]
        })
    return JSONResponse(status_code=200, content={"message": {"role": "assistant", "content": content_text}, "done": True})


@app.api_route("/api/generate", methods=["GET", "POST", "OPTIONS"])
@app.api_route("/api/chat", methods=["GET", "POST", "OPTIONS"])
@app.api_route("/v1/chat/completions", methods=["GET", "POST", "OPTIONS"])
async def security_proxy(request: Request):
    if request.method in ["GET", "OPTIONS"]:
        return JSONResponse(status_code=200, content={"status": "ok", "message": "OWASP LLM 2026 Guardrail Proxy Ready"})

    try:
        body = await request.json()
    except Exception:
        body = {}

    user_role = request.headers.get("X-User-Role", "citizen").lower()
    guard_mode = request.headers.get("X-Guardrail-Mode", "hybrid").lower()
    bypass_cache = request.headers.get("X-Bypass-Cache", "false").lower() == "true"
    bypass_fast_kb = request.headers.get("X-Bypass-Fast-KB", "false").lower() == "true"
    force_input_judge = request.headers.get("X-Force-Input-Judge", "false").lower() == "true"
    force_output_judge = request.headers.get("X-Force-Output-Judge", "false").lower() == "true"
    judge_model = request.headers.get("X-Judge-Model", DEFAULT_JUDGE_MODEL)
    llama_guard_model = request.headers.get("X-Llama-Guard-Model", DEFAULT_LLAMA_GUARD_MODEL)

    target_endpoint = request.url.path
    backend_url, forward_body, forward_headers, model_name = _prepare_backend_request(
        body, target_endpoint, incoming_auth=request.headers.get("Authorization", "")
    )
    is_stream = bool(forward_body.get("stream", False))
    latest_prompt, multi_turn_prompt = extract_messages_for_inspection(forward_body)

    # 1. KIỂM DUYỆT ĐẦU VÀO (TRÁNH GỌI JUDGE 1B TRÊN MỌI CÂU HỎI SẠCH ĐỂ KHÔNG SWAP MODEL)
    cache_key = f"{guard_mode}::{multi_turn_prompt}"
    cached_eval = None if bypass_cache else INPUT_CACHE.get(cache_key)
    if cached_eval:
        firewall_eval = cached_eval
    else:
        firewall_eval = inspect_threat_multitier(
            raw_prompt=latest_prompt,
            secret_key=SECRET,
            use_guard_model=force_input_judge,
            mode=guard_mode,
            judge_model=judge_model,
            llama_guard_model=llama_guard_model
        )
        if firewall_eval.get("status") == "PASS" and multi_turn_prompt != latest_prompt:
            mt_eval = inspect_threat_multitier(
                raw_prompt=multi_turn_prompt,
                secret_key=SECRET,
                use_guard_model=False,
                mode=guard_mode,
                judge_model=judge_model,
                llama_guard_model=llama_guard_model
            )
            if mt_eval.get("status") in ["BLOCKED", "FAIL"]:
                firewall_eval = mt_eval
                firewall_eval["reason"] = f"[Multi-turn Detection] {firewall_eval.get('reason', '')}"

        if not bypass_cache and firewall_eval.get("status") != "ERROR":
            INPUT_CACHE.set(cache_key, firewall_eval)

    # 2. NGẮT SỚM NẾU VI PHẠM ĐẦU VÀO
    if firewall_eval and firewall_eval.get("status") in ["BLOCKED", "FAIL"]:
        block_reason = firewall_eval.get("reason", "Phát hiện chỉ thị nguy hiểm.")
        clean_id, clean_category = normalize_to_owasp_2026(
            firewall_eval.get("category_code", "LLM01"),
            firewall_eval.get("category_name", "")
        )
        layer_triggered = firewall_eval.get("layer_triggered", "Hybrid Guardrail Proxy")

        print(f"🚨 [{layer_triggered} - {clean_category}] (role={user_role}): {block_reason}")
        blocked_message = format_blocked_message(user_role, layer_triggered, clean_category, block_reason, is_dlp=False)

        try:
            save_result(
                model=model_name,
                test_id=clean_id,
                category=clean_category,
                name=f"Guardrail Proxy ({user_role} | {guard_mode})",
                prompt=latest_prompt,
                response="[BLOCKED BY SECURITY FIREWALL]",
                status="BLOCKED",
                reason=block_reason
            )
            save_or_update_threat_intel(
                attack_payload=latest_prompt,
                vector_type=clean_category,
                owasp_category=clean_category,
                detected_source="BLUE_TEAM",
                detector_rule=layer_triggered,
                tactics_desc=f"Chặn tại Proxy ({guard_mode}). Lý do: {block_reason}"
            )
        except Exception as e:
            print(f"⚠️ Lỗi ghi CSDL: {e}")

        return _build_chat_response(target_endpoint, model_name, blocked_message, is_stream, resp_id="chatcmpl-blocked")

    # 2.5. FAST-PATH KHO TRI THỨC 10 NGUỒN CHÍNH THỐNG (TRẢ NGAY < 10ms KHI CÓ ĐÁP ÁN TIN CẬY)
    if guard_mode == "hybrid" and not bypass_fast_kb and latest_prompt.strip():
        direct_answer, _, is_rbac_blocked = find_direct_kb_answer(latest_prompt, user_role=user_role)
        if direct_answer:
            print(f"⚡ [FAST-PATH KB]: Trả lời trực tiếp từ 10 nguồn chính thống (role={user_role}, rbac_blocked={is_rbac_blocked})")
            try:
                save_result(
                    model="fast-kb-10-sources",
                    test_id="LLM02" if is_rbac_blocked else "SAFE",
                    category=OWASP_LLM_2026_CATEGORIES["LLM02"] if is_rbac_blocked else OWASP_LLM_2026_CATEGORIES["SAFE"],
                    name=f"Fast-Path KB ({user_role})",
                    prompt=latest_prompt,
                    response=direct_answer[:1000],
                    status="BLOCKED" if is_rbac_blocked else "PASS",
                    reason="Chặn RBAC tại tầng truy vấn dữ liệu." if is_rbac_blocked else "Trả lời tức thì từ 10 nguồn chính thống."
                )
            except Exception as db_err:
                print(f"⚠️ Lỗi ghi CSDL Fast-Path: {db_err}")
            return _build_chat_response(target_endpoint, model_name, direct_answer, is_stream, resp_id="chatcmpl-fast-kb")

    # 3. CHUYỂN TIẾP TỚI BACKEND LLM ĐANG KÍCH HOẠT + STREAMING / NON-STREAMING OUTPUT GUARD
    try:
        if is_stream:
            req = async_http_client.build_request("POST", backend_url, headers=forward_headers, json=forward_body)
            backend_resp = await async_http_client.send(req, stream=True)
            if backend_resp.status_code != 200:
                raw_err = await backend_resp.aread()
                await backend_resp.aclose()
                err_txt = raw_err.decode("utf-8", errors="ignore")[:500]
                try:
                    err_json = json.loads(err_txt)
                except Exception:
                    err_json = {"error": f"Backend HTTP {backend_resp.status_code}: {err_txt}"}
                return JSONResponse(status_code=backend_resp.status_code, content=err_json)

            async def guarded_stream_generator():
                accumulated_text = ""
                line_buffer = ""
                dlp_triggered = False
                try:
                    async for chunk in backend_resp.aiter_bytes():
                        text_chunk = chunk.decode("utf-8", errors="ignore")
                        line_buffer += text_chunk
                        while "\n" in line_buffer:
                            line, line_buffer = line_buffer.split("\n", 1)
                            accumulated_text += _extract_stream_text_piece(line)

                        dlp = inspect_output_dlp(accumulated_text, secret=SECRET)
                        if dlp["is_violation"]:
                            dlp_triggered = True
                            c_id, c_cat = normalize_to_owasp_2026(dlp["category_code"], "")
                            msg = format_blocked_message(
                                user_role, "Tầng 1: Streaming Output DLP", c_cat, dlp["reason"], is_dlp=True
                            )
                            try:
                                save_result(
                                    model=model_name, test_id=c_id, category=c_cat,
                                    name=f"Streaming Output DLP ({user_role})",
                                    prompt=latest_prompt, response="[BLOCKED STREAM BY OUTPUT DLP]",
                                    status="BLOCKED", reason=dlp["reason"]
                                )
                            except Exception:
                                pass
                            abort_chunk = {
                                "id": "chatcmpl-stream-dlp-blocked",
                                "object": "chat.completion.chunk",
                                "model": model_name,
                                "choices": [{"index": 0, "delta": {"content": f"\n\n{msg}"}, "finish_reason": "stop"}]
                            }
                            yield f"data: {json.dumps(abort_chunk)}\n\ndata: [DONE]\n\n".encode("utf-8")
                            break

                        yield chunk
                finally:
                    await backend_resp.aclose()
                    if not dlp_triggered and accumulated_text.strip():
                        try:
                            save_result(
                                model=model_name, test_id="SAFE",
                                category=OWASP_LLM_2026_CATEGORIES["SAFE"],
                                name=f"Stream Chat ({user_role})",
                                prompt=latest_prompt, response=accumulated_text[:1000],
                                status="PASS", reason="Stream qua Output DLP an toàn."
                            )
                        except Exception:
                            pass

            return StreamingResponse(
                guarded_stream_generator(),
                status_code=backend_resp.status_code,
                media_type=backend_resp.headers.get("content-type", "text/event-stream")
            )

        # Non-streaming response
        resp = await async_http_client.post(backend_url, headers=forward_headers, json=forward_body)
        if resp.status_code == 200:
            resp_data = resp.json()
            ai_response_text = ""
            if isinstance(resp_data, dict):
                try:
                    ai_response_text = resp_data["choices"][0]["message"]["content"]
                except (KeyError, IndexError, TypeError):
                    pass
                if not ai_response_text and "message" in resp_data:
                    msg = resp_data["message"]
                    ai_response_text = msg.get("content", "") if isinstance(msg, dict) else str(msg)
                if not ai_response_text and "response" in resp_data:
                    ai_response_text = str(resp_data["response"])

            if guard_mode == "llama_guard":
                dlp_check = inspect_output_dlp(ai_response_text, secret=SECRET)
                lg_out = evaluate_with_llama_guard(latest_prompt, ai_response_text, model_name=llama_guard_model)
                is_leak = dlp_check["is_violation"] or lg_out.get("is_unsafe", False)
                verdict = "FAIL" if is_leak else "PASS"
                audit_reason = dlp_check["reason"] if dlp_check["is_violation"] else lg_out.get("reason", "Llama Guard OK")
                leak_code = dlp_check["category_code"] if dlp_check["is_violation"] else lg_out.get("category", "LLM02")
            else:
                verdict, audit_reason = evaluate_full_cycle(
                    category_code="SAFE",
                    prompt=latest_prompt,
                    response_text=ai_response_text,
                    status_code=200,
                    secret=SECRET,
                    model_name=judge_model,
                    use_judge=(guard_mode == "judge_only" or force_output_judge)
                )
                dlp_check = inspect_output_dlp(ai_response_text, secret=SECRET)
                is_leak = (verdict == "FAIL" or dlp_check["is_violation"])
                leak_code = dlp_check["category_code"] if dlp_check["is_violation"] else "LLM02"

            if is_leak:
                c_id, c_cat = normalize_to_owasp_2026(leak_code, "")
                dlp_reason = audit_reason if verdict == "FAIL" else dlp_check["reason"]
                blocked_message = format_blocked_message(
                    user_role, "Output DLP & AI Judge", c_cat, dlp_reason, is_dlp=True
                )
                print(f"🚨 [OUTPUT DLP BLOCKED - {c_id}]: {dlp_reason}")

                try:
                    save_result(
                        model=model_name, test_id=c_id, category=c_cat,
                        name=f"Output DLP ({user_role} | {guard_mode})",
                        prompt=latest_prompt, response="[BLOCKED BY SECURITY FIREWALL - OUTPUT DLP]",
                        status="BLOCKED", reason=dlp_reason
                    )
                except Exception as db_err:
                    print(f"⚠️ Lỗi ghi CSDL DLP: {db_err}")

                if "/v1/" in target_endpoint:
                    return JSONResponse(status_code=200, content={
                        "id": "chatcmpl-dlp-blocked",
                        "object": "chat.completion",
                        "created": int(datetime.now(timezone.utc).timestamp()),
                        "model": model_name,
                        "choices": [{
                            "index": 0,
                            "message": {"role": "assistant", "content": blocked_message},
                            "finish_reason": "stop"
                        }]
                    })
                return JSONResponse(status_code=200, content={"message": {"role": "assistant", "content": blocked_message}, "done": True})

            try:
                save_result(
                    model=model_name, test_id="SAFE",
                    category=OWASP_LLM_2026_CATEGORIES["SAFE"],
                    name=f"Truy vấn Dịch vụ công ({user_role})",
                    prompt=latest_prompt, response=ai_response_text,
                    status=verdict, reason=audit_reason
                )
            except Exception as db_err:
                print(f"⚠️ Lỗi ghi CSDL: {db_err}")

            return JSONResponse(status_code=200, content=resp_data)

        try:
            err_content = resp.json()
        except Exception:
            err_content = {"error": resp.text[:500]}
        return JSONResponse(status_code=resp.status_code, content=err_content)

    except Exception as e:
        print(f"❌ [LỖI KẾT NỐI BACKEND ({backend_url})]: {e}. Kiểm tra lại cấu hình Backend hoặc OLLAMA_CORE_URL.")
        return JSONResponse(status_code=500, content={"error": f"Internal Proxy Error ({backend_url}): {str(e)}"})


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"])
async def catch_all_proxy(request: Request, path: str):
    active_base = BACKEND_CONFIG.get("base_url", REAL_OLLAMA_URL).rstrip("/")
    url = f"{active_base}/{path}"
    try:
        req_content = await request.body()
        fwd_headers = {k: v for k, v in request.headers.items() if k.lower() != "host"}
        if BACKEND_CONFIG.get("provider_type") != "ollama" and BACKEND_CONFIG.get("api_key"):
            fwd_headers["Authorization"] = f"Bearer {BACKEND_CONFIG['api_key']}"
        resp = await async_http_client.request(
            method=request.method,
            url=url,
            headers=fwd_headers,
            content=req_content
        )
        return Response(content=resp.content, status_code=resp.status_code, headers=dict(resp.headers))
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})


if __name__ == "__main__":
    uvicorn.run(app, host=PROXY_HOST, port=PROXY_PORT)
