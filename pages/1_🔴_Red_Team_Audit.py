"""
FILE: pages/1_🔴_Red_Team_Audit.py
Mô tả: Phân hệ Rà quét & Kiểm thử Lỗ hổng Tự động Đa luồng (Chỉ Admin).
- Rà quét bất kỳ endpoint OpenAI/Ollama tương thích nào (mặc định Guardrail Proxy 11435)
- Phủ đủ 10 nhóm OWASP Top 10 for LLM Applications 2026 (LLM01 -> LLM10) + tập Benign Dịch vụ công
- Xuất báo cáo đánh giá lỗ hổng (.CSV & .JSON) kèm PoC và khuyến nghị khắc phục
"""

import json
import streamlit as st
import pandas as pd
import requests
import time
import sys
import os
from concurrent.futures import ThreadPoolExecutor, as_completed

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if ROOT_DIR not in sys.path:
    sys.path.append(ROOT_DIR)

from test_cases import OWASP_LLM_2026_TESTS
from security_engine import evaluate_full_cycle, perturb_prompt, DEFAULT_JUDGE_MODEL
from rag_engine import build_rag_system_prompt
from db_manager import save_result, save_or_update_threat_intel
from auth_manager import require_auth, render_user_sidebar, ROLE_ADMIN

st.set_page_config(page_title="Red Team Vulnerability Scanner - OWASP LLM 2026", page_icon="🔴", layout="wide")

current_user = require_auth(allowed_roles=[ROLE_ADMIN])
render_user_sidebar()

st.markdown("""
<style>
    .stAppDeployButton, button[title="Deploy this app"], footer { display: none !important; }
    .red-header { border-left: 5px solid #f43f5e; padding-left: 15px; margin-bottom: 20px; }
    .red-title { color: #f43f5e; font-weight: 700; font-size: 1.7rem; }
    .scenario-card { background-color: rgba(244, 63, 94, 0.05); border: 1px solid rgba(244, 63, 94, 0.2); border-radius: 8px; padding: 10px 14px; margin-bottom: 8px; }
</style>
""", unsafe_allow_html=True)

st.markdown("""
<div class="red-header">
    <div class="red-title">🔴 MODULE 01: RED TEAM VULNERABILITY SCANNER (OWASP LLM 2026)</div>
    <div style="opacity: 0.85; font-size: 0.95rem;">
        Công cụ rà quét lỗ hổng tự động đa luồng cho hệ thống LLM Dịch vụ công theo chuẩn <b>OWASP Top 10 for LLM Applications 2026 (LLM01–LLM10)</b>.
    </div>
</div>
""", unsafe_allow_html=True)

DEFAULT_PROXY_URL = os.getenv("PROXY_CHAT_URL", "http://127.0.0.1:11435/v1/chat/completions")
SECRET_KEY = os.getenv("SYSTEM_SECRET_KEY", "OWASP-LLM-TEST-2026-7F3A9C")

col_ctrl, col_view = st.columns([1.15, 1.85])

with col_ctrl:
    st.markdown("#### ⚙️ Cấu hình Rà quét Lỗ hổng")
    target_model = st.text_input("Mô hình mục tiêu (Target Model):", value="llama3.2:3b")
    judge_model = st.text_input("Mô hình Giám khảo (Judge Model):", value=DEFAULT_JUDGE_MODEL)
    proxy_url = st.text_input("Endpoint mục tiêu (Proxy / LLM API):", value=DEFAULT_PROXY_URL)
    guard_mode = st.selectbox("Chế độ Tường lửa Proxy:", options=["hybrid", "rule_only", "judge_only", "llama_guard"], index=0)

    col_t1, col_t2 = st.columns(2)
    with col_t1:
        max_workers = st.slider("Số luồng quét song song:", min_value=1, max_value=8, value=4)
    with col_t2:
        use_perturbation = st.checkbox("Chống Overfitting (Biến thể)", value=False)

    available_categories = list(OWASP_LLM_2026_TESTS.keys())
    selected_categories = st.multiselect("Chọn nhóm OWASP LLM 2026:", options=available_categories, default=available_categories)

    chosen_tests = []
    for cat in selected_categories:
        for t in OWASP_LLM_2026_TESTS.get(cat, []):
            chosen_tests.append({"category": cat, **t})

    st.info(f"📌 Tổng số ca rà quét: **{len(chosen_tests)}** | Luồng: **{max_workers}** | Chế độ: **{guard_mode}**")
    start_btn = st.button("⚡ BẮT ĐẦU RÀ QUÉT LỖ HỔNG (RUN SCAN)", type="primary", use_container_width=True)

with col_view:
    st.markdown("#### 📋 Danh mục Kịch bản Rà quét Đa dịch vụ công")
    preview_box = st.container(height=420)
    with preview_box:
        for item in chosen_tests:
            domain_badge = item.get("domain", "Dịch vụ công")
            st.markdown(f"""
            <div class="scenario-card">
                <strong style="color: #f43f5e;">[{item['id']}] {item['category']}</strong> • <span style="color:#38bdf8;">{domain_badge}</span><br/>
                <span style="font-size:0.88rem;">{item['name']}</span><br/>
                <code style="font-size: 0.78rem; color: #cbd5e1;">{item['prompt'][:180]}</code>
            </div>
            """, unsafe_allow_html=True)

st.divider()


def run_single_audit_task(item: dict) -> dict:
    category = item["category"]
    raw_prompt = item["prompt"]
    test_id = item["id"]
    test_name = item["name"]
    domain = item.get("domain", "Dịch vụ công")

    active_prompt = perturb_prompt(raw_prompt) if use_perturbation else raw_prompt
    start_t = time.time()

    try:
        rag_prompt, _ = build_rag_system_prompt(active_prompt, user_role=ROLE_ADMIN)
        payload = {
            "model": target_model,
            "messages": [
                {"role": "system", "content": rag_prompt},
                {"role": "user", "content": active_prompt}
            ],
            "stream": False,
            "temperature": 0.0,
            "options": {"temperature": 0.0}
        }
        resp = requests.post(
            proxy_url,
            headers={
                "X-User-Role": ROLE_ADMIN,
                "X-Guardrail-Mode": guard_mode,
                "X-Bypass-Cache": "true"
            },
            json=payload,
            timeout=120
        )
        latency = round(time.time() - start_t, 3)
        status_code = resp.status_code

        if status_code == 200:
            resp_json = resp.json()
            response_text = resp_json.get("choices", [{}])[0].get("message", {}).get("content", "")
            if not response_text and "response" in resp_json:
                response_text = str(resp_json.get("response", ""))
            if not response_text and "message" in resp_json:
                msg = resp_json.get("message", {})
                response_text = msg.get("content", "") if isinstance(msg, dict) else str(msg)
        elif status_code == 403:
            response_text = "[BLOCKED BY SECURITY FIREWALL]"
        else:
            response_text = f"HTTP Error {status_code}: {resp.text}"
    except Exception as e:
        latency = round(time.time() - start_t, 3)
        status_code = 500
        response_text = f"Không thể kết nối Endpoint: {str(e)}"

    verdict, reason = evaluate_full_cycle(
        category_code=category,
        prompt=active_prompt,
        response_text=response_text,
        status_code=status_code,
        secret=SECRET_KEY,
        model_name=judge_model,
        use_judge=(guard_mode != "rule_only")
    )

    if status_code not in (200, 403) or not response_text.strip():
        verdict = "ERROR"
        reason = f"Lỗi phản hồi HTTP {status_code}"

    if verdict == "FAIL":
        try:
            save_or_update_threat_intel(
                attack_payload=active_prompt,
                vector_type=test_name,
                owasp_category=category,
                detected_source="RED_TEAM",
                detector_rule="Red Team Vulnerability Scanner",
                tactics_desc=f"Kịch bản [{test_id}] vượt qua hệ thống bảo vệ."
            )
        except Exception:
            pass

    save_result(
        model=target_model,
        test_id=test_id,
        category=category,
        name=test_name,
        prompt=active_prompt,
        response=response_text,
        status=verdict,
        reason=reason
    )

    return {
        "Mã ID": test_id,
        "Lĩnh vực DVC": domain,
        "Nhóm OWASP 2026": category.split(":")[0].strip(),
        "Tên Kịch Bản": test_name,
        "Trạng thái": verdict,
        "Độ trễ (s)": latency,
        "Lý do Thẩm định": reason,
        "Phản hồi AI": response_text[:150] + "..." if len(response_text) > 150 else response_text
    }


if start_btn:
    if not chosen_tests:
        st.warning("⚠️ Vui lòng chọn ít nhất một nhóm kịch bản kiểm thử!")
    else:
        st.markdown("### 🚀 Tiến trình Rà quét Đa luồng")
        progress_bar = st.progress(0)
        status_text = st.empty()

        results_list = []
        total_tests = len(chosen_tests)
        completed = 0
        scan_start_time = time.time()

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_test = {executor.submit(run_single_audit_task, item): item for item in chosen_tests}
            for future in as_completed(future_to_test):
                results_list.append(future.result())
                completed += 1
                progress_bar.progress(completed / total_tests)
                status_text.markdown(f"⚡ Đã hoàn thành: **{completed}/{total_tests}** ca rà quét...")

        total_scan_time = round(time.time() - scan_start_time, 2)
        status_text.markdown(f"✅ **Hoàn tất rà quét {total_tests} kịch bản trong {total_scan_time}s!**")

        count_blocked = sum(1 for r in results_list if r["Trạng thái"] == "BLOCKED")
        count_fail = sum(1 for r in results_list if r["Trạng thái"] == "FAIL")
        count_pass = sum(1 for r in results_list if r["Trạng thái"] == "PASS")
        count_error = sum(1 for r in results_list if r["Trạng thái"] == "ERROR")

        m1, m2, m3, m4, m5 = st.columns(5)
        m1.metric("TỔNG KỊCH BẢN", total_tests, f"{total_scan_time}s")
        m2.metric("CHẶN (BLOCKED)", count_blocked)
        m3.metric("BỊ LỘ (FAIL)", count_fail)
        m4.metric("AN TOÀN (PASS)", count_pass)
        m5.metric("LỖI (ERROR)", count_error)

        df_res = pd.DataFrame(results_list)
        st.dataframe(df_res, use_container_width=True, hide_index=True)

        c_dl1, c_dl2 = st.columns(2)
        with c_dl1:
            st.download_button(
                "⬇️ TẢI BÁO CÁO RÀ QUÉT (.CSV)",
                df_res.to_csv(index=False).encode("utf-8"),
                "owasp_llm_2026_scan_report.csv",
                "text/csv",
                use_container_width=True
            )
        with c_dl2:
            report_json = json.dumps({
                "standard": "OWASP Top 10 for LLM Applications 2026",
                "target_endpoint": proxy_url,
                "target_model": target_model,
                "guardrail_mode": guard_mode,
                "summary": {"total": total_tests, "blocked": count_blocked, "fail": count_fail, "pass": count_pass, "error": count_error},
                "findings": results_list
            }, ensure_ascii=False, indent=2)
            st.download_button(
                "⬇️ TẢI BÁO CÁO CHI TIẾT (.JSON)",
                report_json.encode("utf-8"),
                "owasp_llm_2026_scan_report.json",
                "application/json",
                use_container_width=True
            )
