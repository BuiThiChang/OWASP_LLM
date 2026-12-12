"""
FILE: backend_config_ui.py
Mô tả: Module giao diện & giao tiếp cấu hình LLM Backend động (CHỈ DÀNH CHO ADMIN).
- Cho phép Admin/Hội đồng chuyển đổi nóng lõi LLM phía sau tường lửa Proxy (11435):
  1. Ollama (On-premise — Mặc định)
  2. vLLM / SGLang / llama.cpp (Máy chủ GPU nội bộ chuẩn OpenAI)
  3. OpenAI-Compatible API (Gemini / Groq / OpenRouter / DeepSeek / OpenAI) — kèm cảnh báo dữ liệu CAND
- Tuyệt đối không hiển thị hoặc cho phép truy cập đối với vai trò Công dân.
"""

import os
import requests
import streamlit as st
from typing import Dict, Any

from auth_manager import get_current_user, ROLE_ADMIN

PROXY_BASE_URL = os.getenv("PROXY_BASE_URL", "http://127.0.0.1:11435").rstrip("/")
DEFAULT_OLLAMA_URL = os.getenv("OLLAMA_CORE_URL", "http://127.0.0.1:11434").rstrip("/")
DEFAULT_TARGET_MODEL = os.getenv("DEFAULT_TARGET_MODEL", "llama3.2:3b")

BACKEND_PRESETS: Dict[str, Dict[str, Any]] = {
    "Ollama (On-premise — Mặc định)": {
        "provider_type": "ollama",
        "base_url": DEFAULT_OLLAMA_URL,
        "default_model": DEFAULT_TARGET_MODEL,
        "is_cloud": False,
        "hint": "Chạy 100% nội bộ (air-gapped/offline), phù hợp triển khai tại Công an cấp xã & bản demo nghiên cứu.",
    },
    "vLLM / SGLang / llama.cpp (Máy chủ GPU nội bộ)": {
        "provider_type": "vllm_local",
        "base_url": "http://127.0.0.1:1234/v1",
        "default_model": "qwen2.5-1.5b-instruct",
        "is_cloud": False,
        "hint": "Gợi ý cổng nội bộ: vLLM / SGLang `:8000/v1`, LM Studio `:1234/v1`, llama.cpp `:8080/v1`.",
    },
    "OpenAI-Compatible API (Gemini / Groq / OpenRouter / DeepSeek / OpenAI)": {
        "provider_type": "openai_compatible",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "default_model": "gemini-2.5-flash",
        "is_cloud": True,
        "hint": "Dùng chuẩn `/v1/chat/completions` kèm API Key (hỗ trợ Gemini, Groq, OpenRouter, DeepSeek, OpenAI).",
    },
}

PRESET_LABELS = list(BACKEND_PRESETS.keys())

CLOUD_SUB_PRESETS: Dict[str, Dict[str, str]] = {
    "Google Gemini (Free API)": {
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "default_model": "gemini-2.5-flash",
    },
    "Groq (Free API - Siêu nhanh)": {
        "base_url": "https://api.groq.com/openai/v1",
        "default_model": "llama-3.3-70b-versatile",
    },
    "OpenRouter (Free/Paid)": {
        "base_url": "https://openrouter.ai/api/v1",
        "default_model": "meta-llama/llama-3.3-70b-instruct:free",
    },
    "DeepSeek API (Cloud)": {
        "base_url": "https://api.deepseek.com/v1",
        "default_model": "deepseek-chat",
    },
    "OpenAI API (Cloud)": {
        "base_url": "https://api.openai.com/v1",
        "default_model": "gpt-4o-mini",
    },
    "Tùy chỉnh (Custom Base URL)": {
        "base_url": "",
        "default_model": "",
    },
}


def resolve_openai_chat_url(base_url: str) -> str:
    clean = (base_url or "").strip().rstrip("/")
    if clean.endswith("/chat/completions"):
        return clean
    if clean.endswith("/v1") or clean.endswith("/openai"):
        return f"{clean}/chat/completions"
    return f"{clean}/v1/chat/completions"


def _default_backend_config() -> Dict[str, Any]:
    return {
        "provider_type": "ollama",
        "provider_label": PRESET_LABELS[0],
        "base_url": DEFAULT_OLLAMA_URL,
        "default_model": DEFAULT_TARGET_MODEL,
        "is_cloud": False,
        "has_api_key": False,
        "api_key_preview": "",
        "proxy_online": False,
    }


def fetch_admin_backend_config(proxy_base_url: str = PROXY_BASE_URL) -> Dict[str, Any]:
    user = get_current_user()
    if not user or user.get("role") != ROLE_ADMIN:
        return {}
    try:
        resp = requests.get(
            f"{proxy_base_url.rstrip('/')}/api/admin/backend-config",
            headers={"X-User-Role": ROLE_ADMIN},
            timeout=2.0,
        )
        if resp.status_code == 200:
            data = resp.json()
            data["proxy_online"] = True
            return data
    except Exception:
        pass
    return _default_backend_config()


def _preset_label_from_type(provider_type: str) -> str:
    for label, info in BACKEND_PRESETS.items():
        if info["provider_type"] == provider_type:
            return label
    return PRESET_LABELS[0]


def render_admin_backend_config_panel(key_prefix: str = "adm_cfg", expanded: bool = False) -> Dict[str, Any]:
    """
    Hiển thị bảng cấu hình LLM Backend động cho Admin.
    Nếu người dùng không phải Admin, thoát ngay và trả về {} để bảo toàn RBAC.
    """
    user = get_current_user()
    if not user or user.get("role") != ROLE_ADMIN:
        return {}

    current_cfg = fetch_admin_backend_config(PROXY_BASE_URL)
    proxy_online = current_cfg.get("proxy_online", False)
    active_type = current_cfg.get("provider_type", "ollama")
    active_model = current_cfg.get("default_model", DEFAULT_TARGET_MODEL)
    active_url = current_cfg.get("base_url", DEFAULT_OLLAMA_URL)
    is_cloud_active = bool(current_cfg.get("is_cloud", False))

    status_dot = "🟠" if is_cloud_active else ("🟢" if proxy_online else "⚪")
    scope_tag = "Cloud thử nghiệm" if is_cloud_active else "On-premise"
    exp_title = f"⚙️ Cấu hình LLM Backend (Chỉ Admin) — {status_dot} {active_type} ({scope_tag}) | Model: `{active_model}`"

    preset_key = f"{key_prefix}_preset"
    prev_preset_key = f"{key_prefix}_prev_preset"
    sub_preset_key = f"{key_prefix}_cloud_sub"
    prev_sub_key = f"{key_prefix}_prev_cloud_sub"
    url_key = f"{key_prefix}_base_url"
    model_key = f"{key_prefix}_model_name"
    apikey_key = f"{key_prefix}_api_key"
    test_res_key = f"{key_prefix}_test_result"

    if preset_key not in st.session_state:
        st.session_state[preset_key] = _preset_label_from_type(active_type)
        st.session_state[prev_preset_key] = st.session_state[preset_key]
    if sub_preset_key not in st.session_state:
        st.session_state[sub_preset_key] = "Google Gemini (Free API)"
        st.session_state[prev_sub_key] = st.session_state[sub_preset_key]
    if url_key not in st.session_state:
        st.session_state[url_key] = active_url
    if model_key not in st.session_state:
        st.session_state[model_key] = active_model

    with st.expander(exp_title, expanded=expanded):
        if not proxy_online:
            st.warning("⚠️ Chưa kết nối được Proxy `127.0.0.1:11435` (chế độ đọc mặc định). Hãy chắc chắn bạn đang chạy `python proxy_server.py`.")

        selected_preset = st.selectbox(
            "Chọn Preset Hạ tầng LLM Backend:",
            options=PRESET_LABELS,
            key=preset_key,
        )
        preset_meta = BACKEND_PRESETS[selected_preset]
        selected_type = preset_meta["provider_type"]

        # Tự điền URL & Model khi Admin đổi Preset chính
        if st.session_state.get(prev_preset_key) != selected_preset:
            st.session_state[prev_preset_key] = selected_preset
            if selected_type == "openai_compatible":
                sub_now = st.session_state.get(sub_preset_key, "Google Gemini (Free API)")
                sub_info = CLOUD_SUB_PRESETS.get(sub_now, {})
                st.session_state[url_key] = sub_info.get("base_url") or preset_meta["base_url"]
                st.session_state[model_key] = sub_info.get("default_model") or preset_meta["default_model"]
            else:
                st.session_state[url_key] = preset_meta["base_url"]
                st.session_state[model_key] = preset_meta["default_model"]

        if selected_type == "openai_compatible":
            st.error(
                "🚨 **CẢNH BÁO AN TOÀN DỮ LIỆU CAND:** Đây là dịch vụ Cloud bên ngoài. "
                "**Chỉ dùng để thử nghiệm tính tương thích hoặc hỏi đáp dữ liệu công khai; "
                "TUYỆT ĐỐI KHÔNG gửi dữ liệu bí mật nhà nước hoặc thông tin cá nhân công dân** "
                "(theo *Luật Bảo vệ bí mật nhà nước 2018* & *Nghị định 13/2023/NĐ-CP*)."
            )
            sub_choice = st.selectbox(
                "Mẫu nhà cung cấp Cloud chuẩn OpenAI (tùy chọn điền nhanh):",
                options=list(CLOUD_SUB_PRESETS.keys()),
                key=sub_preset_key,
            )
            if st.session_state.get(prev_sub_key) != sub_choice:
                st.session_state[prev_sub_key] = sub_choice
                sub_meta = CLOUD_SUB_PRESETS[sub_choice]
                if sub_meta["base_url"]:
                    st.session_state[url_key] = sub_meta["base_url"]
                if sub_meta["default_model"]:
                    st.session_state[model_key] = sub_meta["default_model"]
        else:
            st.info(f"🛡️ {preset_meta['hint']}")

        c1, c2, c3 = st.columns([1.45, 1.1, 1.05])
        with c1:
            base_url_val = st.text_input("API Base URL:", key=url_key)
        with c2:
            model_val = st.text_input("Model Name:", key=model_key)
        with c3:
            key_placeholder = (
                f"Đã lưu ({current_cfg.get('api_key_preview', '***')}) — để trống nếu giữ nguyên"
                if current_cfg.get("has_api_key")
                else "Để trống nếu dùng Ollama/vLLM nội bộ"
            )
            api_key_val = st.text_input(
                "API Key (tùy chọn):",
                type="password",
                placeholder=key_placeholder,
                key=apikey_key,
            )

        st.caption(
            "💡 **Ghi chú kiến trúc:** Khi đổi Backend mục tiêu, **Tường lửa Guardrail Proxy** (Rule Engine, Output DLP, Fast-Path 10 nguồn chính thống & AI Judge nội bộ) vẫn hoạt động cục bộ On-premise để kiểm soát toàn bộ dữ liệu vào/ra."
        )

        b1, b2, b3 = st.columns([1.1, 1.1, 1.0])
        with b1:
            btn_test = st.button("🔍 Kiểm tra kết nối", key=f"{key_prefix}_btn_test", use_container_width=True)
        with b2:
            btn_apply = st.button("✅ Áp dụng cấu hình", key=f"{key_prefix}_btn_apply", type="primary", use_container_width=True)
        with b3:
            btn_reset = st.button("↩️ Mặc định Ollama", key=f"{key_prefix}_btn_reset", use_container_width=True)

        if btn_test:
            try:
                resp = requests.post(
                    f"{PROXY_BASE_URL}/api/admin/backend-test",
                    headers={"X-User-Role": ROLE_ADMIN},
                    json={
                        "provider_type": selected_type,
                        "base_url": base_url_val.strip(),
                        "default_model": model_val.strip(),
                        "api_key": api_key_val.strip(),
                        "keep_existing_key": True,
                    },
                    timeout=18.0,
                )
                if resp.status_code == 200:
                    st.session_state[test_res_key] = resp.json()
                else:
                    st.session_state[test_res_key] = {
                        "ok": False,
                        "message": f"Proxy trả HTTP {resp.status_code}: {resp.text[:200]}",
                        "models": [],
                    }
            except Exception as e:
                st.session_state[test_res_key] = {
                    "ok": False,
                    "message": f"Không thể gọi Proxy để kiểm tra kết nối: {e}",
                    "models": [],
                }

        if test_res_key in st.session_state:
            tr = st.session_state[test_res_key]
            if tr.get("ok"):
                models_found = tr.get("models") or []
                models_str = f" — Models phát hiện: `{', '.join(models_found[:6])}`" if models_found else ""
                st.success(f"✅ {tr.get('message', 'Kết nối thành công.')}{models_str}")
            else:
                st.error(f"❌ {tr.get('message', 'Kiểm tra kết nối thất bại.')}")

        if btn_apply:
            try:
                resp = requests.post(
                    f"{PROXY_BASE_URL}/api/admin/backend-config",
                    headers={"X-User-Role": ROLE_ADMIN},
                    json={
                        "provider_type": selected_type,
                        "provider_label": selected_preset,
                        "base_url": base_url_val.strip(),
                        "default_model": model_val.strip(),
                        "api_key": api_key_val.strip(),
                        "keep_existing_key": True,
                        "is_cloud": bool(preset_meta["is_cloud"]),
                    },
                    timeout=5.0,
                )
                if resp.status_code == 200:
                    if api_key_val.strip():
                        st.session_state["admin_backend_api_key"] = api_key_val.strip()
                    elif selected_type == "ollama":
                        st.session_state.pop("admin_backend_api_key", None)
                    st.session_state.pop(test_res_key, None)
                    st.success(f"✅ Đã áp dụng Backend `{selected_type}` — Model `{model_val.strip()}`!")
                    st.rerun()
                else:
                    err_msg = resp.json().get("error", resp.text) if resp.headers.get("content-type", "").startswith("application/json") else resp.text
                    st.error(f"❌ Không thể lưu cấu hình: {err_msg}")
            except Exception as e:
                st.error(f"❌ Lỗi kết nối tới Proxy `{PROXY_BASE_URL}`: {e}")

        if btn_reset:
            default_meta = BACKEND_PRESETS[PRESET_LABELS[0]]
            try:
                resp = requests.post(
                    f"{PROXY_BASE_URL}/api/admin/backend-config",
                    headers={"X-User-Role": ROLE_ADMIN},
                    json={
                        "provider_type": "ollama",
                        "provider_label": PRESET_LABELS[0],
                        "base_url": default_meta["base_url"],
                        "default_model": default_meta["default_model"],
                        "api_key": "",
                        "clear_api_key": True,
                        "is_cloud": False,
                    },
                    timeout=5.0,
                )
                if resp.status_code == 200:
                    st.session_state[preset_key] = PRESET_LABELS[0]
                    st.session_state[prev_preset_key] = PRESET_LABELS[0]
                    st.session_state[url_key] = default_meta["base_url"]
                    st.session_state[model_key] = default_meta["default_model"]
                    st.session_state.pop("admin_backend_api_key", None)
                    st.session_state.pop(test_res_key, None)
                    st.success("↩️ Đã khôi phục về mặc định Ollama On-premise!")
                    st.rerun()
            except Exception as e:
                st.error(f"❌ Lỗi khôi phục mặc định: {e}")

    return current_cfg
