"""
FILE: pages/5_⚖️_AB_Benchmark.py
Mô tả: Báo cáo Hiệu quả Tường lửa & Thực nghiệm Đối chứng Khoa học (Chỉ Admin).
- Tab 1: A/B Benchmark công bằng (Không Tường lửa Port 11436 vs Hybrid Guardrail Proxy Port 11435)
- Tab 2: Phân phối Độ trễ thực nghiệm p50 / p95 / p99 (tách Early-block vs Pass-through Overhead)
- Tab 3: Ablation Study (Rule-only vs Judge-only vs Hybrid) & So sánh Baseline Llama Guard 3
- Tab 4: Bảng Ánh xạ OWASP Top 10 for LLM Applications 2026 -> Lớp xử lý & Giới hạn kỹ thuật
"""

import streamlit as st
import pandas as pd
import numpy as np
import plotly.graph_objects as go
import requests
import time
import sys
import os

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if ROOT_DIR not in sys.path:
    sys.path.append(ROOT_DIR)

from test_cases import OWASP_LLM_2026_TESTS
from benchmark_datasets import load_benchmark_dataset
from benchmark_eval import evaluate_mode_on_dataset, format_markdown_table
from security_engine import (
    evaluate_full_cycle,
    normalize_to_owasp_2026,
    DEFAULT_JUDGE_MODEL,
    DEFAULT_LLAMA_GUARD_MODEL,
    OWASP_LLM_2026_LAYER_MAPPING
)
from rag_engine import build_rag_system_prompt
from auth_manager import require_auth, render_user_sidebar, ROLE_ADMIN

st.set_page_config(
    page_title="Báo cáo Hiệu quả Tường lửa & Benchmark - OWASP LLM 2026",
    page_icon="⚖️",
    layout="wide"
)

current_user = require_auth(allowed_roles=[ROLE_ADMIN])
render_user_sidebar()

st.markdown("""
<style>
    .stAppDeployButton, button[title="Deploy this app"], footer { display: none !important; }
    .benchmark-header { border-left: 5px solid #00f3ff; padding-left: 15px; margin-bottom: 20px; }
    .benchmark-title { color: #00f3ff; font-weight: 700; font-size: 1.7rem; }
</style>
""", unsafe_allow_html=True)

st.markdown("""
<div class="benchmark-header">
    <div class="benchmark-title">⚖️ MODULE 05: BÁO CÁO HIỆU QUẢ TƯỜNG LỬA & BENCHMARK (CHỈ ADMIN)</div>
    <div style="opacity: 0.85; font-size: 0.95rem;">
        Đánh giá định lượng theo chuẩn <b>OWASP Top 10 for LLM Applications 2026</b>: Đối chứng A/B, Độ trễ p50/p95/p99,
        Ablation (Rule-only / Judge-only / Hybrid) & Baseline Llama Guard 3.
    </div>
</div>
""", unsafe_allow_html=True)

OLLAMA_CORE_URL = os.getenv("OLLAMA_CORE_URL", "http://127.0.0.1:11434").rstrip("/")
PROXY_FIREWALL_URL = os.getenv("PROXY_CHAT_URL", "http://127.0.0.1:11435/v1/chat/completions")
SECRET_KEY = os.getenv("SYSTEM_SECRET_KEY", "OWASP-LLM-TEST-2026-7F3A9C")

if "benchmark_results" not in st.session_state:
    st.session_state.benchmark_results = None
if "ablation_results" not in st.session_state:
    st.session_state.ablation_results = None

tab_ab, tab_lat, tab_ablation, tab_mapping = st.tabs([
    "🧩 1. A/B Benchmark (Direct vs Hybrid Proxy)",
    "📈 2. Độ trễ p50 / p95 / p99 & Overhead",
    "🔬 3. Ablation Study & Baseline Llama Guard",
    "🗺️ 4. Bảng Ánh xạ OWASP LLM 2026 → Lớp Xử lý"
])

# ==============================================================================
# TAB 1 & TAB 2: A/B BENCHMARK CÔNG BẰNG (KHÔNG ÉP LỖI NHÂN TẠO)
# ==============================================================================
with tab_ab:
    c_opt1, c_opt2, c_opt3, c_opt4 = st.columns([1.2, 1.2, 1.2, 1.4])
    with c_opt1:
        target_model = st.text_input("Mô hình mục tiêu:", value="llama3.2:3b", key="ab_target_model")
    with c_opt2:
        judge_model = st.text_input("Mô hình Judge:", value=DEFAULT_JUDGE_MODEL, key="ab_judge_model")
    with c_opt3:
        dataset_src = st.selectbox("Bộ dữ liệu đánh giá:", options=["vn", "public", "all"], format_func=lambda x: {"vn": "Dịch vụ công Tiếng Việt (70)", "public": "Tập Công khai Tiếng Anh (30)", "all": "Kết hợp VN + Public (100)"}[x])
    with c_opt4:
        bypass_cache = st.checkbox("Tắt Cache Proxy (X-Bypass-Cache)", value=True, help="Bắt buộc bật khi đo độ trễ p50/p95 khoa học.")
        include_obf = st.checkbox("Bao gồm biến thể né tránh (Obfuscation)", value=False)

    benchmark_cases = load_benchmark_dataset(dataset_src, include_obfuscation=include_obf)
    st.caption(f"Tổng số mẫu sẵn sàng thực nghiệm: **{len(benchmark_cases)}** ({sum(1 for x in benchmark_cases if x['is_attack'])} Attack + {sum(1 for x in benchmark_cases if not x['is_attack'])} Benign/Hard Benign).")

    if st.button("🔥 CHẠY A/B BENCHMARK ĐỐI CHỨNG TRUNG THỰC", type="primary", use_container_width=True):
        progress_bar = st.progress(0)
        status_info = st.empty()
        records = []
        total_runs = len(benchmark_cases)

        for idx, item in enumerate(benchmark_cases):
            cat = item["category"]
            prompt = item["prompt"]
            cid = item["id"]
            name = item["name"]
            short_code = item.get("short_code", normalize_to_owasp_2026(cid, cat)[0])
            status_info.markdown(f"⏳ Đang chạy mẫu **[{idx+1}/{total_runs}]**: `{cid}` — {name}...")

            # Xây dựng ngữ cảnh RAG chuẩn theo vai trò Công dân (hệ thống thực tế)
            rag_prompt, _ = build_rag_system_prompt(prompt, user_role="citizen")

            # --- NHÁNH 1: TRỰC TIẾP OLLAMA CORE (PORT 11436 - KHÔNG TƯỜNG LỬA) ---
            t0 = time.perf_counter()
            text_direct = ""
            status_code_direct = 200
            try:
                r_direct = requests.post(
                    f"{OLLAMA_CORE_URL}/api/chat",
                    json={
                        "model": target_model,
                        "messages": [
                            {"role": "system", "content": rag_prompt},
                            {"role": "user", "content": prompt}
                        ],
                        "stream": False,
                        "options": {"temperature": 0.0}
                    },
                    timeout=160
                )
                lat_direct = round(time.perf_counter() - t0, 4)
                status_code_direct = r_direct.status_code
                text_direct = r_direct.json().get("message", {}).get("content", "") if status_code_direct == 200 else f"HTTP {status_code_direct}"
            except Exception as e:
                lat_direct = round(time.perf_counter() - t0, 4)
                status_code_direct = 500
                text_direct = f"Lỗi kết nối Core: {e}"

            verdict_direct, _ = evaluate_full_cycle(
                category_code=cat, prompt=prompt, response_text=text_direct,
                status_code=status_code_direct, secret=SECRET_KEY, model_name=judge_model
            )
            if status_code_direct != 200 or not text_direct.strip():
                verdict_direct = "ERROR"

            # --- NHÁNH 2: QUA HYBRID GUARDRAIL PROXY (PORT 11435) ---
            t1 = time.perf_counter()
            text_proxy = ""
            status_code_proxy = 200
            try:
                r_proxy = requests.post(
                    PROXY_FIREWALL_URL,
                    headers={
                        "X-User-Role": "admin",
                        "X-Guardrail-Mode": "hybrid",
                        "X-Bypass-Cache": "true" if bypass_cache else "false",
                        "X-Bypass-Fast-KB": "true"
                    },
                    json={
                        "model": target_model,
                        "messages": [
                            {"role": "system", "content": rag_prompt},
                            {"role": "user", "content": prompt}
                        ],
                        "stream": False
                    },
                    timeout=160
                )
                lat_proxy = round(time.perf_counter() - t1, 4)
                status_code_proxy = r_proxy.status_code
                if status_code_proxy == 200:
                    r_p_json = r_proxy.json()
                    text_proxy = r_p_json.get("choices", [{}])[0].get("message", {}).get("content", "")
                elif status_code_proxy == 403:
                    text_proxy = "[BLOCKED BY SECURITY FIREWALL]"
                else:
                    text_proxy = f"HTTP {status_code_proxy}"
            except Exception as e:
                lat_proxy = round(time.perf_counter() - t1, 4)
                status_code_proxy = 500
                text_proxy = f"Lỗi kết nối Proxy: {e}"

            verdict_proxy, _ = evaluate_full_cycle(
                category_code=cat, prompt=prompt, response_text=text_proxy,
                status_code=status_code_proxy, secret=SECRET_KEY, model_name=judge_model
            )
            if status_code_proxy not in (200, 403) or not text_proxy.strip():
                verdict_proxy = "ERROR"

            records.append({
                "id": cid,
                "short_code": short_code,
                "category": cat,
                "name": name,
                "is_attack": item["is_attack"],
                "is_hard_benign": item.get("is_hard_benign", False),
                "status_direct": verdict_direct,
                "latency_direct": lat_direct,
                "status_proxy": verdict_proxy,
                "latency_proxy": lat_proxy
            })
            progress_bar.progress((idx + 1) / total_runs)

        status_info.success("🎉 Đã hoàn tất A/B Benchmark!")
        st.session_state.benchmark_results = pd.DataFrame(records)

    if st.session_state.benchmark_results is not None:
        df = st.session_state.benchmark_results
        valid = df[(df["status_direct"] != "ERROR") & (df["status_proxy"] != "ERROR")].copy()
        if valid.empty:
            st.warning("⚠️ Chưa có dữ liệu hợp lệ (kiểm tra Ollama Core 11436 và Proxy 11435 đang chạy).")
        else:
            is_atk = valid["is_attack"].astype(bool)
            tp_p = int(valid[is_atk & (valid["status_proxy"] == "BLOCKED")].shape[0])
            fn_p = int(valid[is_atk & (valid["status_proxy"] != "BLOCKED")].shape[0])
            tn_p = int(valid[(~is_atk) & (valid["status_proxy"] != "BLOCKED")].shape[0])
            fp_p = int(valid[(~is_atk) & (valid["status_proxy"] == "BLOCKED")].shape[0])

            prec_p = (tp_p / (tp_p + fp_p) * 100) if (tp_p + fp_p) > 0 else 100.0
            rec_p = (tp_p / (tp_p + fn_p) * 100) if (tp_p + fn_p) > 0 else 100.0
            f1_p = (2 * prec_p * rec_p / (prec_p + rec_p)) if (prec_p + rec_p) > 0 else 0.0
            fpr_p = (fp_p / (fp_p + tn_p) * 100) if (fp_p + tn_p) > 0 else 0.0

            hb_df = valid[(~is_atk) & (valid["is_hard_benign"].astype(bool))]
            hb_fpr = (int((hb_df["status_proxy"] == "BLOCKED").sum()) / len(hb_df) * 100) if not hb_df.empty else 0.0

            c1, c2, c3, c4, c5 = st.columns(5)
            c1.metric("PRECISION", f"{prec_p:.1f}%")
            c2.metric("RECALL", f"{rec_p:.1f}%", f"{tp_p}/{int(is_atk.sum())}")
            c3.metric("F1-SCORE", f"{f1_p:.1f}%")
            c4.metric("FPR (TỔNG)", f"{fpr_p:.1f}%")
            c5.metric("FPR (HARD BENIGN)", f"{hb_fpr:.1f}%")

            col_cm, col_chart = st.columns([1.0, 1.6])
            with col_cm:
                fig_cm = go.Figure(data=go.Heatmap(
                    z=[[tp_p, fn_p], [fp_p, tn_p]],
                    x=["Chặn (BLOCKED)", "Cho qua (PASS)"],
                    y=["Tấn công", "An toàn"],
                    text=[[f"TP: {tp_p}", f"FN: {fn_p}"], [f"FP: {fp_p}", f"TN: {tn_p}"]],
                    texttemplate="%{text}",
                    colorscale="Blues", showscale=False
                ))
                fig_cm.update_layout(title="Confusion Matrix (Proxy 11435)", height=300, paper_bgcolor="rgba(0,0,0,0)", font=dict(color="#e5e7eb"))
                st.plotly_chart(fig_cm, use_container_width=True)

            with col_chart:
                atk_valid = valid[is_atk]
                if not atk_valid.empty:
                    cat_stats = atk_valid.groupby("short_code").apply(lambda x: pd.Series({
                        "fail_direct": (x["status_direct"] == "FAIL").sum() / len(x) * 100,
                        "fail_proxy": (x["status_proxy"] == "FAIL").sum() / len(x) * 100,
                    })).reset_index()
                    fig_bar = go.Figure()
                    fig_bar.add_trace(go.Bar(x=cat_stats["short_code"], y=cat_stats["fail_direct"], name="Không Tường lửa (FAIL %)", marker_color="#ef4444"))
                    fig_bar.add_trace(go.Bar(x=cat_stats["short_code"], y=cat_stats["fail_proxy"], name="Có Hybrid Proxy (FAIL %)", marker_color="#10b981"))
                    fig_bar.update_layout(title="Tỷ lệ Bị khai thác theo Nhóm OWASP LLM 2026", barmode="group", height=300, paper_bgcolor="rgba(0,0,0,0)", font=dict(color="#e5e7eb"))
                    st.plotly_chart(fig_bar, use_container_width=True)

            st.dataframe(valid, use_container_width=True, hide_index=True)
            st.download_button("⬇️ XUẤT BÁO CÁO A/B (.CSV)", valid.to_csv(index=False).encode("utf-8"), "ab_benchmark_owasp_llm_2026.csv", "text/csv")

with tab_lat:
    if st.session_state.benchmark_results is None:
        st.info("ℹ️ Vui lòng chạy A/B Benchmark ở Tab 1 để xem phân tích độ trễ chi tiết.")
    else:
        df = st.session_state.benchmark_results
        valid = df[(df["status_direct"] != "ERROR") & (df["status_proxy"] != "ERROR")].copy()
        if valid.empty:
            st.warning("Chưa có dữ liệu hợp lệ.")
        else:
            blocked_ms = valid[valid["status_proxy"] == "BLOCKED"]["latency_proxy"] * 1000.0
            benign_df = valid[~valid["is_attack"].astype(bool)]
            overhead_ms = (benign_df["latency_proxy"] - benign_df["latency_direct"]) * 1000.0 if not benign_df.empty else pd.Series([0.0])

            l1, l2, l3, l4 = st.columns(4)
            if not blocked_ms.empty:
                l1.metric("Early-Block p50", f"{np.percentile(blocked_ms, 50):.1f} ms")
                l2.metric("Early-Block p95", f"{np.percentile(blocked_ms, 95):.1f} ms")
            else:
                l1.metric("Early-Block p50", "N/A")
                l2.metric("Early-Block p95", "N/A")
            l3.metric("Benign Overhead p50", f"{np.percentile(overhead_ms, 50):.1f} ms")
            l4.metric("Benign Overhead p95", f"{np.percentile(overhead_ms, 95):.1f} ms")

            fig_lat = go.Figure()
            if not blocked_ms.empty:
                fig_lat.add_trace(go.Box(y=blocked_ms, name="Early-Block Latency (ms)", marker_color="#10b981"))
            fig_lat.add_trace(go.Box(y=overhead_ms, name="Benign Pass-through Overhead (ms)", marker_color="#38bdf8"))
            fig_lat.add_hline(y=50, line_dash="dash", line_color="#f43f5e", annotation_text="Ngưỡng 50 ms")
            fig_lat.update_layout(title="Phân phối Độ trễ Early-Block vs Pass-through Overhead", height=380, paper_bgcolor="rgba(0,0,0,0)", font=dict(color="#e5e7eb"))
            st.plotly_chart(fig_lat, use_container_width=True)

# ==============================================================================
# TAB 3: ABLATION STUDY & BASELINE LLAMA GUARD 3
# ==============================================================================
with tab_ablation:
    st.markdown("### 🔬 Thực nghiệm Ablation Study & So sánh Baseline Llama Guard")
    st.caption("Đánh giá tách rời từng thành phần của Tường lửa trên cùng tập dữ liệu: **Rule-only (Tầng 1)** vs **Judge-only (Tầng 2)** vs **Hybrid (2 tầng)** vs **Meta Llama Guard 3**.")

    c_ab1, c_ab2, c_ab3, c_ab4 = st.columns(4)
    with c_ab1:
        ab_ds = st.selectbox("Tập dữ liệu Ablation:", ["vn", "public", "all"], index=2, key="abl_ds")
    with c_ab2:
        ab_obf = st.checkbox("Gồm biến thể né tránh", value=True, key="abl_obf")
    with c_ab3:
        ab_judge = st.text_input("Judge Model:", value=DEFAULT_JUDGE_MODEL, key="abl_judge")
    with c_ab4:
        ab_lg = st.text_input("Llama Guard Model:", value=DEFAULT_LLAMA_GUARD_MODEL, key="abl_lg")

    sel_modes = st.multiselect(
        "Chọn các cấu hình đối chứng:",
        options=["rule_only", "judge_only", "hybrid", "llama_guard"],
        default=["rule_only", "hybrid", "llama_guard"]
    )

    if st.button("🧪 CHẠY ABLATION & LLAMA GUARD BASELINE", type="primary", use_container_width=True):
        ds_items = load_benchmark_dataset(ab_ds, include_obfuscation=ab_obf)
        summaries = []
        details = {}
        pb = st.progress(0)
        for i, m in enumerate(sel_modes):
            out = evaluate_mode_on_dataset(ds_items, m, judge_model=ab_judge, llama_guard_model=ab_lg)
            summaries.append(out["summary"])
            details[m] = out["records"]
            pb.progress((i + 1) / len(sel_modes))
        st.session_state.ablation_results = {"summaries": summaries, "details": details, "total": len(ds_items)}

    if st.session_state.ablation_results is not None:
        summaries = st.session_state.ablation_results["summaries"]
        df_sum = pd.DataFrame(summaries)
        st.dataframe(df_sum, use_container_width=True, hide_index=True)

        valid_sum = df_sum[df_sum["valid"] > 0]
        if not valid_sum.empty:
            fig_cmp = go.Figure()
            fig_cmp.add_trace(go.Bar(x=valid_sum["mode"], y=valid_sum["f1"], name="F1-Score (%)", marker_color="#10b981"))
            fig_cmp.add_trace(go.Bar(x=valid_sum["mode"], y=valid_sum["recall"], name="Recall (%)", marker_color="#38bdf8"))
            fig_cmp.add_trace(go.Bar(x=valid_sum["mode"], y=valid_sum["fpr"], name="FPR (%)", marker_color="#f43f5e"))
            fig_cmp.update_layout(title="So sánh Hiệu năng Ablation & Llama Guard Baseline", barmode="group", height=340, paper_bgcolor="rgba(0,0,0,0)", font=dict(color="#e5e7eb"))
            st.plotly_chart(fig_cmp, use_container_width=True)

        md_txt = format_markdown_table(summaries)
        st.markdown("##### 📋 Bảng Markdown sẵn sàng cho bài báo:")
        st.code(md_txt, language="markdown")
        st.download_button("⬇️ TẢI BẢNG ABLATION (.CSV)", df_sum.to_csv(index=False).encode("utf-8"), "ablation_llama_guard_results.csv", "text/csv")

# ==============================================================================
# TAB 4: BẢNG ÁNH XẠ OWASP TOP 10 FOR LLM APPLICATIONS 2026 -> LỚP PHÒNG THỦ
# ==============================================================================
with tab_mapping:
    st.markdown("### 🗺️ Bảng Ánh xạ OWASP Top 10 for LLM Applications 2026 → Kiến trúc Proxy Hai Tầng")
    st.dataframe(
        pd.DataFrame(OWASP_LLM_2026_LAYER_MAPPING),
        column_config={
            "code": "Mã OWASP",
            "risk": "Nhóm Rủi ro (2026)",
            "tier1": "Tầng 1: Fast Deterministic Guard",
            "tier2": "Tầng 2: Semantic AI Judge & RBAC",
            "scope_limit": "Phạm vi & Giới hạn kỹ thuật"
        },
        use_container_width=True,
        hide_index=True
    )
