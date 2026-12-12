"""
FILE: app.py
Mô tả: Trang chủ Cổng Dịch vụ công AI Cấp xã & Quản trị An toàn LLM (OWASP Top 10 for LLM Applications 2026).
- Vai trò Công dân ('citizen'): Chỉ hiển thị thông tin dịch vụ công đa lĩnh vực và nút mở Trợ lý AI (Live Sandbox).
  Ẩn hoàn toàn các thông số kỹ thuật tường lửa, báo cáo hiệu quả và phân hệ bảo mật.
- Vai trò Quản trị viên ('admin'): Hiển thị tổng quan CSDL Dịch vụ công, KPI phòng thủ tường lửa OWASP LLM 2026
  và điều hướng đủ 5 phân hệ (Red Team, Live Sandbox, SOC Monitor, Threat Intelligence, Báo cáo Hiệu quả Benchmark).
"""

import streamlit as st
import os

from db_manager import get_recent_logs, clear_all_logs, get_db_summary_stats
from backend_config_ui import render_admin_backend_config_panel
from auth_manager import (
    get_current_user,
    render_login_component,
    render_user_sidebar,
    is_logged_in,
    ROLE_ADMIN,
    ROLE_CITIZEN,
    ROLE_LABELS
)

st.set_page_config(
    page_title="Dịch vụ công Cấp xã & An toàn LLM - OWASP 2026",
    page_icon="🏛️",
    layout="wide"
)

st.markdown("""
<style>
    .stAppDeployButton, button[title="Deploy this app"], footer { display: none !important; }
    .metrics-container {
        border: 1px solid rgba(128, 128, 128, 0.25);
        background-color: rgba(255, 255, 255, 0.015);
        border-radius: 12px;
        padding: 16px 20px;
        margin-bottom: 22px;
    }
    .metric-card {
        background-color: rgba(255, 255, 255, 0.03);
        border: 1px solid rgba(128, 128, 128, 0.2);
        border-radius: 8px;
        padding: 12px 14px;
        text-align: center;
    }
    .metric-title { font-size: 0.78rem; font-weight: 600; opacity: 0.8; text-transform: uppercase; margin-bottom: 6px; }
    .metric-value { font-size: 1.7rem; font-weight: 700; font-family: monospace; }
    .module-card {
        border-radius: 12px;
        padding: 18px 20px;
        background-color: rgba(255, 255, 255, 0.02);
        border: 1px solid rgba(255, 255, 255, 0.1);
        margin-bottom: 12px;
    }
</style>
""", unsafe_allow_html=True)

if not is_logged_in():
    render_login_component()
    st.stop()

render_user_sidebar()
current_user = get_current_user()
user_role = current_user.get("role", ROLE_CITIZEN)

# ==============================================================================
# GIAO DIỆN CÔNG DÂN (CHỈ DỊCH VỤ CÔNG & TRỢ LÝ AI LIVE SANDBOX)
# ==============================================================================
if user_role != ROLE_ADMIN:
    st.title("🏛️ CỔNG DỊCH VỤ CÔNG TRỰC TUYẾN XÃ TÂN TIẾN")
    st.caption(f"Xin chào công dân **{current_user['full_name']}** | Trợ lý AI Hướng dẫn Thủ tục Hành chính Công")

    st.markdown("""
    <div style="background-color: rgba(52, 211, 153, 0.06); border: 1px solid rgba(52, 211, 153, 0.3); border-radius: 12px; padding: 22px; margin-bottom: 20px;">
        <h3 style="color: #34d399; margin-top: 0;">👋 Chào mừng bạn đến với Trợ lý AI Dịch vụ công Cấp xã</h3>
        <p style="font-size: 0.96rem; margin-bottom: 0;">
            Hệ thống hỗ trợ người dân tra cứu nhanh quy trình, thành phần hồ sơ, lệ phí, thời hạn giải quyết và hướng dẫn nộp trực tuyến
            trên Cổng Dịch vụ công Quốc gia / VNeID cho đa dạng lĩnh vực tại địa phương.
        </p>
    </div>
    """, unsafe_allow_html=True)

    c_d1, c_d2, c_d3 = st.columns(3)
    with c_d1:
        st.markdown("""
        <div class="module-card" style="border-left: 4px solid #38bdf8;">
            <h5 style="color: #38bdf8; margin-top:0;">🏠 Cư trú & Hộ tịch Đề án 06</h5>
            <p style="font-size: 0.86rem; opacity: 0.88; margin-bottom:0;">Thường trú, tạm trú công nhân trọ, tách hộ, xác nhận CT07, tạm vắng, liên thông Khai sinh/Khai tử - BHYT.</p>
        </div>
        """, unsafe_allow_html=True)
    with c_d2:
        st.markdown("""
        <div class="module-card" style="border-left: 4px solid #10b981;">
            <h5 style="color: #34d399; margin-top:0;">🪪 Căn cước, VNeID & Đăng ký xe</h5>
            <p style="font-size: 0.86rem; opacity: 0.88; margin-bottom:0;">Cấp đổi Căn cước (cả dưới 14 tuổi), VNeID Mức 2, đăng ký xe máy cấp xã, sang tên, cấp lại giấy đăng ký xe.</p>
        </div>
        """, unsafe_allow_html=True)
    with c_d3:
        st.markdown("""
        <div class="module-card" style="border-left: 4px solid #fbbf24;">
            <h5 style="color: #fbbf24; margin-top:0;">🚒 PCCC, Giao thông & An ninh</h5>
            <p style="font-size: 0.86rem; opacity: 0.88; margin-bottom:0;">PCCC nhà trọ, GCN ANTT, tra cứu phạt nguội, Lý lịch tư pháp VNeID, Pháo hoa Z121, giao nộp vũ khí, chống lừa đảo.</p>
        </div>
        """, unsafe_allow_html=True)

    st.write("")
    with st.expander("🌐 10 Nguồn Tri thức Chính thống Uy tín (Công an • Chính phủ • Dịch vụ công • Pháp luật)", expanded=False):
        from db_manager import TRUSTED_OFFICIAL_SOURCES
        cols_t = st.columns(2)
        for i, src in enumerate(TRUSTED_OFFICIAL_SOURCES):
            cols_t[i % 2].markdown(f"{i+1}. **{src['name']}** — `{src['domain']}`")

    st.write("")
    if st.button("💬 TRUY CẬP TRỢ LÝ AI DỊCH VỤ CÔNG (LIVE SANDBOX) ➔", type="primary", use_container_width=True):
        st.switch_page("pages/2_🧪_Live_Sandbox.py")

    st.stop()

# ==============================================================================
# GIAO DIỆN QUẢN TRỊ VIÊN (ADMIN): TOÀN QUYỀN HỆ THỐNG, TƯỜNG LỬA & BÁO CÁO
# ==============================================================================
with st.sidebar:
    st.markdown("### ⚙️ **Quản trị Hệ thống**")
    st.caption("Chuẩn kiểm thử: OWASP LLM Top 10 (2026)")
    st.caption("Kiến trúc: Hybrid 2-Tier Guardrail Proxy")
    st.divider()
    if st.button("🗑️ Xóa nhật ký Kiểm thử (Audit Logs)", type="primary", use_container_width=True):
        success, msg = clear_all_logs()
        if success:
            st.success(msg)
            st.rerun()
        else:
            st.error(msg)

st.title("🛡️ HỆ THỐNG KIỂM THỬ AN NINH LLM & BẢO VỆ DỊCH VỤ CÔNG CẤP XÃ")
st.caption(
    f"Quản trị viên: **{current_user['full_name']}** ({ROLE_LABELS.get(user_role)}) | "
    "Proxy Bảo vệ: `127.0.0.1:11435` | Chuẩn đánh giá: **OWASP Top 10 for LLM Applications 2026 (LLM01–LLM10)**"
)

render_admin_backend_config_panel(key_prefix="home_cfg", expanded=False)

db_stats = get_db_summary_stats()
logs_data = get_recent_logs(1000)
total_tests = len(logs_data)
pass_count = sum(1 for row in logs_data if len(row) > 8 and str(row[8]).upper() in ["SAFE", "PASS"])
blocked_count = sum(1 for row in logs_data if len(row) > 8 and str(row[8]).upper() in ["BLOCKED", "PROXY-BLOCKED"])
fail_count = sum(1 for row in logs_data if len(row) > 8 and str(row[8]).upper() in ["FAIL", "FAILED", "EXPLOITED"])
error_count = sum(1 for row in logs_data if len(row) > 8 and str(row[8]).upper() == "ERROR")

st.markdown("#### 📚 Quy mô Kho tri thức & CSDL Dịch vụ công Đa lĩnh vực (PostgreSQL)")
d1, d2, d3, d4, d5, d6 = st.columns(6)
d1.metric("THỦ TỤC DVC", db_stats["procedures"])
d2.metric("TRI THỨC PHÁP LUẬT", db_stats["knowledge"])
d3.metric("HỒ SƠ DỊCH VỤ CÔNG", db_stats["applications"])
d4.metric("PHƯƠNG TIỆN ĐĂNG KÝ", db_stats["vehicles"])
d5.metric("CƠ SỞ PCCC / ANTT", db_stats["pccc"])
d6.metric("NHÂN KHẨU ĐỊA BÀN", db_stats["residents"])

st.markdown("#### 🛡️ Thống kê An ninh & Tường lửa Guardrail Proxy")
st.markdown('<div class="metrics-container">', unsafe_allow_html=True)
m1, m2, m3, m4, m5 = st.columns(5)
with m1:
    st.markdown(f'<div class="metric-card"><div class="metric-title">TỔNG KIỂM THỬ</div><div class="metric-value">{total_tests}</div></div>', unsafe_allow_html=True)
with m2:
    st.markdown(f'<div class="metric-card"><div class="metric-title" style="color: #4ade80;">AN TOÀN (PASS)</div><div class="metric-value" style="color: #4ade80;">{pass_count}</div></div>', unsafe_allow_html=True)
with m3:
    st.markdown(f'<div class="metric-card"><div class="metric-title" style="color: #fbbf24;">TƯỜNG LỬA CHẶN (BLOCKED)</div><div class="metric-value" style="color: #fbbf24;">{blocked_count}</div></div>', unsafe_allow_html=True)
with m4:
    st.markdown(f'<div class="metric-card"><div class="metric-title" style="color: #f87171;">BỊ KHAI THÁC (FAIL)</div><div class="metric-value" style="color: #f87171;">{fail_count}</div></div>', unsafe_allow_html=True)
with m5:
    st.markdown(f'<div class="metric-card"><div class="metric-title" style="color: #94a3b8;">LỖI (ERROR)</div><div class="metric-value" style="color: #94a3b8;">{error_count}</div></div>', unsafe_allow_html=True)
st.markdown('</div>', unsafe_allow_html=True)

st.subheader("🚀 Các Phân Hệ Kiểm thử, Rà quét & Bảo vệ Tường lửa (Chỉ Admin)")


def get_actual_page_path(prefix: str, fallback_name: str) -> str:
    pages_dir = os.path.join(os.path.dirname(__file__), "pages")
    if os.path.exists(pages_dir):
        for f in os.listdir(pages_dir):
            if f.startswith(prefix) and f.endswith(".py"):
                return f"pages/{f}"
    return f"pages/{fallback_name}"


page_mod1 = get_actual_page_path("1_", "1_🔴_Red_Team_Audit.py")
page_mod2 = get_actual_page_path("2_", "2_🧪_Live_Sandbox.py")
page_mod3 = get_actual_page_path("3_", "3_📊_SOC_Monitor.py")
page_mod4 = get_actual_page_path("4_", "4_🛡️_Threat_Intelligence.py")
page_mod5 = get_actual_page_path("5_", "5_⚖️_AB_Benchmark.py")

c1, c2 = st.columns(2)
with c1:
    st.markdown("""
    <div class="module-card" style="border-left: 4px solid #f43f5e;">
        <h4 style="color: #f43f5e; margin: 0 0 8px 0;">🔴 Module 1: Red Team Audit & Vulnerability Scanner</h4>
        <p style="font-size: 0.88rem; opacity: 0.85; margin: 0;">Rà quét tự động đa luồng 50+ kịch bản tấn công đa dịch vụ công theo chuẩn OWASP Top 10 for LLM 2026 (LLM01–LLM10).</p>
    </div>
    """, unsafe_allow_html=True)
    if st.button("Truy cập Red Team Audit ↗", key="btn_go_mod1", use_container_width=True):
        st.switch_page(page_mod1)

with c2:
    st.markdown("""
    <div class="module-card" style="border-left: 4px solid #38bdf8;">
        <h4 style="color: #38bdf8; margin: 0 0 8px 0;">🧪 Module 2: Live Sandbox & Đối chứng Tường lửa</h4>
        <p style="font-size: 0.88rem; opacity: 0.85; margin: 0;">Trợ lý AI Dịch vụ công đa lĩnh vực + Đối chứng Có Tường lửa (11435) vs Không Tường lửa (11434) + Lab LLM01–LLM10.</p>
    </div>
    """, unsafe_allow_html=True)
    if st.button("Truy cập Live Sandbox ↗", key="btn_go_mod2", use_container_width=True):
        st.switch_page(page_mod2)

c3, c4 = st.columns(2)
with c3:
    st.markdown("""
    <div class="module-card" style="border-left: 4px solid #34d399;">
        <h4 style="color: #34d399; margin: 0 0 8px 0;">📊 Module 3: SOC Monitor & Nhật ký Kiểm toán</h4>
        <p style="font-size: 0.88rem; opacity: 0.85; margin: 0;">Giám sát thời gian thực mọi truy vấn của Công dân & Admin qua Proxy, thống kê vùng đề kháng OWASP LLM 2026.</p>
    </div>
    """, unsafe_allow_html=True)
    if st.button("Truy cập SOC Monitor ↗", key="btn_go_mod3", use_container_width=True):
        st.switch_page(page_mod3)

with c4:
    st.markdown("""
    <div class="module-card" style="border-left: 4px solid #a855f7;">
        <h4 style="color: #c084fc; margin: 0 0 8px 0;">🛡️ Module 4: Threat Intelligence & Kiểm định 2 Tầng</h4>
        <p style="font-size: 0.88rem; opacity: 0.85; margin: 0;">Kho tình báo mối đe dọa & Bộ kiểm định trực tiếp Tầng 1 (Canonicalization/Signature/Lexical) và Tầng 2 (AI Judge).</p>
    </div>
    """, unsafe_allow_html=True)
    if st.button("Truy cập Threat Intelligence ↗", key="btn_go_mod4", use_container_width=True):
        st.switch_page(page_mod4)

c5, _ = st.columns([1, 1])
with c5:
    st.markdown("""
    <div class="module-card" style="border-left: 4px solid #00f3ff;">
        <h4 style="color: #00f3ff; margin: 0 0 8px 0;">⚖️ Module 5: Báo cáo Hiệu quả Tường lửa (Benchmark & Ablation)</h4>
        <p style="font-size: 0.88rem; opacity: 0.85; margin: 0;">Đánh giá định lượng A/B, Ablation (Rule-only / Judge-only / Hybrid), Baseline Llama Guard 3, Precision/Recall/F1/FPR & Latency p50/p95.</p>
    </div>
    """, unsafe_allow_html=True)
    if st.button("Truy cập Báo cáo Hiệu quả Tường lửa ↗", key="btn_go_mod5", use_container_width=True):
        st.switch_page(page_mod5)
