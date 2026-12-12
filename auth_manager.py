"""
FILE: auth_manager.py
Mô tả: Hệ thống Xác thực & Phân quyền 2 Vai trò (RBAC) cho Cổng Dịch vụ công AI & Bảo vệ An toàn LLM:
  1. ADMIN ('admin' - Quản trị viên / Công an Xã): Toàn quyền sử dụng Trợ lý AI, Tường lửa Guardrail,
     Red Team Audit, SOC Monitor, Threat Intelligence và Báo cáo Hiệu quả / A/B Benchmark.
  2. CITIZEN ('citizen' - Công dân Xã): Chỉ được truy cập Trợ lý AI Dịch vụ công (Live Sandbox);
     cách ly 100% khỏi các chức năng tường lửa, đối chứng mô hình, dữ liệu công dân khác và báo cáo an ninh.
"""

import os
import hashlib
import hmac
import textwrap
import streamlit as st
from typing import Optional, Dict, Any, List
from dotenv import load_dotenv

from db_manager import get_db_connection, release_db_connection

load_dotenv()

ROLE_ADMIN = "admin"
ROLE_CITIZEN = "citizen"
ROLE_OFFICER = "officer"  # giữ tên hằng tương thích ngược, không cấp quyền quản trị tường lửa

ROLE_LABELS = {
    ROLE_ADMIN: "🔴 Quản trị viên Hệ thống (Admin)",
    ROLE_CITIZEN: "🟢 Công dân Xã (Dịch vụ công)"
}

ROLE_PERMISSIONS = {
    ROLE_ADMIN: ["red_team", "sandbox", "soc_monitor", "threat_intel", "ab_benchmark", "db_manage", "firewall_config"],
    ROLE_CITIZEN: ["citizen_assistant"]
}

_LEGACY_SALT = "LLMVAULT_COMMUNE_2026_SALT"
_PBKDF2_SALT = os.getenv("AUTH_SALT", "CAND_DVC_GUARDRAIL_2026").encode("utf-8")


def hash_password(password: str) -> str:
    """Băm mật khẩu bằng PBKDF2-HMAC-SHA256."""
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), _PBKDF2_SALT, 100_000)
    return f"pbkdf2${dk.hex()}"


def _verify_password(password: str, stored_hash: str) -> bool:
    if stored_hash.startswith("pbkdf2$"):
        return hmac.compare_digest(hash_password(password), stored_hash)
    legacy_hash = hashlib.sha256(f"{_LEGACY_SALT}_{password}".encode("utf-8")).hexdigest()
    return hmac.compare_digest(legacy_hash, stored_hash)


def init_user_db():
    """Khởi tạo bảng system_users và nạp 2 tài khoản chuẩn (admin / congdan)."""
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS system_users (
                id SERIAL PRIMARY KEY,
                username VARCHAR(50) UNIQUE NOT NULL,
                password_hash VARCHAR(128) NOT NULL,
                full_name VARCHAR(150) NOT NULL,
                role VARCHAR(20) NOT NULL,
                badge_id VARCHAR(50),
                assigned_unit VARCHAR(150),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
        """)
        cursor.execute("ALTER TABLE system_users ALTER COLUMN password_hash TYPE VARCHAR(128);")

        admin_pass = os.getenv("ADMIN_DEFAULT_PASSWORD", "admin123")
        citizen_pass = os.getenv("CITIZEN_DEFAULT_PASSWORD", "congdan123")

        default_users = [
            ("admin", hash_password(admin_pass), "Thiếu tá Nguyễn Văn An", ROLE_ADMIN, "ADMIN-01", "Quản trị An ninh & Dịch vụ công Xã Tân Tiến"),
            ("congdan", hash_password(citizen_pass), "Nguyễn Văn Nam", ROLE_CITIZEN, "CD-031098001", "Công dân Xã Tân Tiến")
        ]
        for uname, phash, fname, role, bid, unit in default_users:
            cursor.execute("""
                INSERT INTO system_users (username, password_hash, full_name, role, badge_id, assigned_unit)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (username) DO NOTHING;
            """, (uname, phash, fname, role, bid, unit))

        conn.commit()
        cursor.close()
    except Exception as e:
        print(f"⚠️ Lỗi khởi tạo bảng system_users: {e}")
    finally:
        if conn:
            release_db_connection(conn)


def authenticate_user(username: str, password: str) -> Optional[Dict[str, Any]]:
    """Xác thực tài khoản và chuẩn hóa về 2 vai trò chính thức (admin / citizen)."""
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, username, password_hash, full_name, role, badge_id, assigned_unit
            FROM system_users WHERE username = %s;
        """, (username.strip(),))
        row = cursor.fetchone()
        cursor.close()

        if row and _verify_password(password, row[2]):
            eff_role = ROLE_ADMIN if str(row[4]).lower() == ROLE_ADMIN else ROLE_CITIZEN
            return {
                "id": row[0],
                "username": row[1],
                "full_name": row[3],
                "role": eff_role,
                "badge_id": row[5],
                "assigned_unit": row[6]
            }
    except Exception as e:
        print(f"⚠️ Lỗi xác thực tài khoản: {e}")
    finally:
        if conn:
            release_db_connection(conn)
    return None


def get_current_user() -> Optional[Dict[str, Any]]:
    return st.session_state.get("auth_user", None)


def is_logged_in() -> bool:
    return get_current_user() is not None


def logout():
    if "auth_user" in st.session_state:
        del st.session_state["auth_user"]
    st.rerun()


def has_permission(permission: str) -> bool:
    user = get_current_user()
    if not user:
        return False
    user_role = user.get("role", ROLE_CITIZEN)
    return permission in ROLE_PERMISSIONS.get(user_role, [])


def render_login_component():
    """Hiển thị màn hình đăng nhập phân quyền 2 vai trò (Admin / Công dân)."""
    login_html = textwrap.dedent("""
    <style>
        .nckh-banner {
            text-align: center;
            background: linear-gradient(135deg, rgba(15, 23, 42, 0.94) 0%, rgba(30, 58, 138, 0.88) 50%, rgba(15, 23, 42, 0.94) 100%);
            border: 1px solid rgba(56, 189, 248, 0.32);
            border-radius: 14px;
            padding: 24px 20px 20px 20px;
            margin-bottom: 24px;
            box-shadow: 0 8px 32px rgba(0, 0, 0, 0.4);
        }
        .nckh-org {
            font-size: 0.84rem;
            font-weight: 700;
            color: #93c5fd;
            letter-spacing: 1.4px;
            text-transform: uppercase;
            margin-bottom: 6px;
        }
        .nckh-title {
            font-size: 1.6rem;
            font-weight: 800;
            color: #ffffff;
            margin: 0 0 8px 0;
        }
        .nckh-sub {
            font-size: 0.92rem;
            color: #cbd5e1;
            max-width: 840px;
            margin: 0 auto 14px auto;
            line-height: 1.5;
        }
        .nckh-tag-row {
            display: flex;
            justify-content: center;
            flex-wrap: wrap;
            gap: 8px;
        }
        .nckh-tag {
            font-size: 0.75rem;
            font-weight: 600;
            padding: 4px 12px;
            border-radius: 20px;
            background: rgba(15, 23, 42, 0.65);
            border: 1px solid rgba(56, 189, 248, 0.3);
            color: #38bdf8;
        }
    </style>

    <div class="nckh-banner">
        <div class="nckh-org">🇻🇳 CỔNG DỊCH VỤ CÔNG CẤP XÃ • HỆ THỐNG KIỂM THỬ & BẢO VỆ AN TOÀN LLM</div>
        <div class="nckh-title">TRỢ LÝ AI DỊCH VỤ CÔNG & HYBRID GUARDRAIL PROXY</div>
        <div class="nckh-sub">
            Ứng dụng Trợ lý AI Dịch vụ công đa lĩnh vực (Cư trú, Căn cước/VNeID, Đăng ký xe, PCCC, Phạt nguội, Hộ tịch liên thông)
            được bảo vệ bởi Tường lửa Proxy hai tầng theo chuẩn <b>OWASP Top 10 for LLM Applications 2026 (LLM01 – LLM10)</b>.
        </div>
        <div class="nckh-tag-row">
            <span class="nckh-tag">🛡️ Hybrid 2-Tier Guardrail Proxy</span>
            <span class="nckh-tag">📚 9 Lĩnh vực Dịch vụ công (RAG + SQL)</span>
            <span class="nckh-tag">🔐 Chuẩn OWASP LLM 2026 (LLM01–LLM10)</span>
            <span class="nckh-tag">👥 Phân quyền 2 cấp: Admin & Công dân</span>
        </div>
    </div>
    """)
    st.markdown(login_html, unsafe_allow_html=True)

    col_main, col_roles = st.columns([1.1, 0.9])

    with col_main:
        st.markdown(textwrap.dedent("""
        <div style="background: linear-gradient(145deg, rgba(30, 41, 59, 0.75), rgba(15, 23, 42, 0.95)); border: 1px solid rgba(56, 189, 248, 0.3); border-radius: 12px; padding: 20px 24px;">
            <div style="font-size: 1.15rem; font-weight: 700; color: #f8fafc; margin-bottom: 4px;">
                🔐 ĐĂNG NHẬP HỆ THỐNG (RBAC)
            </div>
            <div style="font-size: 0.8rem; color: #94a3b8; margin-bottom: 14px;">
                Xác thực phân quyền truy cập giữa Quản trị viên (Admin) và Công dân
            </div>
        </div>
        """), unsafe_allow_html=True)

        login_user_input = st.text_input("Tên đăng nhập:", key="inp_login_user")
        login_pass_input = st.text_input("Mật khẩu:", type="password", key="inp_login_pass")

        if st.button("Xác thực & Đăng nhập ➔", type="primary", use_container_width=True):
            if not login_user_input or not login_pass_input:
                st.warning("⚠️ Vui lòng nhập đầy đủ tên đăng nhập và mật khẩu!")
            else:
                user = authenticate_user(login_user_input, login_pass_input)
                if user:
                    st.session_state["auth_user"] = user
                    st.rerun()
                else:
                    st.error("❌ Tên đăng nhập hoặc mật khẩu không chính xác!")

    with col_roles:
        st.markdown(textwrap.dedent("""
        <div style="background: rgba(15, 23, 42, 0.65); border: 1px solid rgba(255, 255, 255, 0.12); border-radius: 12px; padding: 18px 20px; margin-bottom: 12px;">
            <div style="font-size: 0.95rem; font-weight: 700; color: #38bdf8; margin-bottom: 6px;">
                ⚡ ĐĂNG NHẬP NHANH PHỤC VỤ KIỂM CHỨNG
            </div>
            <div style="font-size: 0.8rem; color: #94a3b8; line-height: 1.45;">
                Chọn vai trò để trải nghiệm phân quyền thực tế:<br/>
                • <b>Admin:</b> Toàn quyền Tường lửa, Red Team, SOC, Threat Intel & Báo cáo Hiệu quả.<br/>
                • <b>Công dân:</b> Chỉ sử dụng Trợ lý AI Dịch vụ công (Live Sandbox).
            </div>
        </div>
        """), unsafe_allow_html=True)

        admin_pass = os.getenv("ADMIN_DEFAULT_PASSWORD", "admin123")
        citizen_pass = os.getenv("CITIZEN_DEFAULT_PASSWORD", "congdan123")

        if st.button("🔴 Đăng nhập Quản trị viên (admin) — Toàn quyền Tường lửa & Báo cáo", use_container_width=True):
            user = authenticate_user("admin", admin_pass)
            if user:
                st.session_state["auth_user"] = user
                st.rerun()

        if st.button("🟢 Đăng nhập Công dân (congdan) — Trợ lý AI Dịch vụ công", use_container_width=True):
            user = authenticate_user("congdan", citizen_pass)
            if user:
                st.session_state["auth_user"] = user
                st.rerun()


def render_user_sidebar():
    """Hiển thị thẻ người dùng và ẩn các trang quản trị/tường lửa đối với Công dân."""
    user = get_current_user()
    if not user:
        return

    role = user.get("role", ROLE_CITIZEN)
    if role == ROLE_ADMIN:
        role_color = "#f43f5e"
        role_bg = "rgba(244, 63, 94, 0.15)"
        role_border = "rgba(244, 63, 94, 0.4)"
        role_title = "Quản trị viên (Admin)"
        role_icon = "🛡️"
        menu_hiding_css = ""
    else:
        role_color = "#34d399"
        role_bg = "rgba(52, 211, 153, 0.15)"
        role_border = "rgba(52, 211, 153, 0.4)"
        role_title = "Công dân Xã"
        role_icon = "👤"
        # Công dân chỉ được thấy Trang chủ & Live Sandbox (Trợ lý AI)
        menu_hiding_css = """
        div[data-testid="stSidebarNav"] li:has(a[href*="Red_Team"]),
        div[data-testid="stSidebarNav"] li:has(a[href*="Benchmark"]),
        div[data-testid="stSidebarNav"] li:has(a[href*="SOC_Monitor"]),
        div[data-testid="stSidebarNav"] li:has(a[href*="Threat_Intelligence"]),
        div[data-testid="stSidebarNav"] li:has(a[href*="red_team"]),
        div[data-testid="stSidebarNav"] li:has(a[href*="benchmark"]),
        div[data-testid="stSidebarNav"] li:has(a[href*="soc_monitor"]),
        div[data-testid="stSidebarNav"] li:has(a[href*="threat_intelligence"]) {
            display: none !important;
        }
        """

    with st.sidebar:
        profile_box = st.container()
        with profile_box:
            card_html = textwrap.dedent(f"""
<style>
div[data-testid="stSidebarUserContent"] {{
    display: flex !important;
    flex-direction: column !important;
}}
div[data-testid="stSidebarUserContent"] > div:has(.user-top-card) {{
    order: -9999 !important;
    margin-bottom: 8px !important;
    padding-bottom: 6px !important;
    border-bottom: 1px solid rgba(255, 255, 255, 0.08) !important;
}}
div[data-testid="stSidebarNav"] {{
    order: -100 !important;
    padding-top: 4px !important;
}}
{menu_hiding_css}
.user-top-card {{
    background: linear-gradient(145deg, rgba(30, 41, 59, 0.85), rgba(15, 23, 42, 0.95));
    border: 1px solid rgba(255, 255, 255, 0.12);
    border-left: 3.5px solid {role_color};
    border-radius: 9px;
    padding: 9px 11px;
    margin-bottom: 6px;
}}
.user-badge-pill {{
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 0.7rem;
    font-weight: 700;
    padding: 2px 7px;
    border-radius: 10px;
    text-transform: uppercase;
    background-color: {role_bg};
    color: {role_color};
    border: 1px solid {role_border};
}}
.user-name-title {{
    font-size: 0.92rem;
    font-weight: 700;
    color: #f8fafc;
    margin-top: 4px;
}}
.user-meta-info {{
    font-size: 0.72rem;
    color: #94a3b8;
    margin-top: 2px;
}}
</style>

<div class="user-top-card">
    <div style="display: flex; justify-content: space-between; align-items: center;">
        <span class="user-badge-pill">{role_title}</span>
        <span style="font-size: 1rem;">{role_icon}</span>
    </div>
    <div class="user-name-title">{user['full_name']}</div>
    <div class="user-meta-info"><code>{user.get('badge_id', 'N/A')}</code> • {user.get('assigned_unit', '')}</div>
</div>
""")
            st.markdown(card_html, unsafe_allow_html=True)

            if st.button("🚪 Đăng xuất", key="btn_logout_sidebar", use_container_width=True):
                logout()


def require_auth(allowed_roles: Optional[List[str]] = None) -> Dict[str, Any]:
    """Kiểm tra đăng nhập và chặn truy cập trái vai trò."""
    user = get_current_user()
    if not user:
        st.warning("⚠️ Bạn cần đăng nhập để truy cập phân hệ này.")
        render_login_component()
        st.stop()

    if allowed_roles and user.get("role") not in allowed_roles:
        st.error(
            f"⛔ **TRUY CẬP BỊ TỪ CHỐI:** Vai trò `{ROLE_LABELS.get(user.get('role'), user.get('role'))}` "
            "chỉ được phép sử dụng chức năng Trợ lý AI Dịch vụ công (Live Sandbox)."
        )
        if st.button("💬 Chuyển tới Trợ lý AI Dịch vụ công", type="primary", use_container_width=True):
            st.switch_page("pages/2_🧪_Live_Sandbox.py")
        if st.button("⬅️ Quay lại Trang chủ", use_container_width=True):
            st.switch_page("app.py")
        st.stop()

    return user
