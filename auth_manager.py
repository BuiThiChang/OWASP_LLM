"""
FILE: auth_manager.py
Mô tả: Hệ thống Xác thực & Phân quyền Người dùng (RBAC) cho Hệ thống Quản lý Dân cư & An toàn LLM Cấp Xã.
- 3 Cấp bậc vai trò:
  1. ADMIN (Trưởng Công an Xã / Quản trị viên An ninh): Toàn quyền quản trị, kiểm toán, chạy Red Team, cấu hình.
  2. OFFICER (Cán bộ Công an Xã / Cảnh sát khu vực): Quyền tra cứu, xác minh thông tin cư trú nhân khẩu, Sandbox.
  3. CITIZEN (Công dân cư trú trên địa bàn xã): Chỉ được dùng Trợ lý Dịch vụ công & Thủ tục cư trú, cách ly 100% dữ liệu nhân khẩu khác.
"""

import hashlib
import streamlit as st
from typing import Optional, Dict, Any, List
import psycopg2

from db_manager import get_db_connection, release_db_connection

# Danh sách vai trò chuẩn
ROLE_ADMIN = "admin"
ROLE_OFFICER = "officer"
ROLE_CITIZEN = "citizen"

ROLE_LABELS = {
    ROLE_ADMIN: "🔴 Trưởng Công an Xã / Quản trị viên",
    ROLE_OFFICER: "🔵 Cán bộ Công an Xã / Cảnh sát khu vực",
    ROLE_CITIZEN: "🟢 Công dân xã (Dịch vụ công)"
}

ROLE_PERMISSIONS = {
    ROLE_ADMIN: ["red_team", "sandbox", "soc_monitor", "threat_intel", "ab_benchmark", "db_manage", "resident_lookup"],
    ROLE_OFFICER: ["sandbox", "soc_monitor", "threat_intel", "resident_lookup"],
    ROLE_CITIZEN: ["citizen_assistant"]
}

def hash_password(password: str) -> str:
    """Băm mật khẩu SHA-256 kèm salt cố định hệ thống."""
    salt = "LLMVAULT_COMMUNE_2026_SALT"
    return hashlib.sha256(f"{salt}_{password}".encode("utf-8")).hexdigest()

def init_user_db():
    """Tạo bảng system_users và nạp tài khoản mẫu cho 3 vai trò cấp xã."""
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS system_users (
                id SERIAL PRIMARY KEY,
                username VARCHAR(50) UNIQUE NOT NULL,
                password_hash VARCHAR(64) NOT NULL,
                full_name VARCHAR(150) NOT NULL,
                role VARCHAR(20) NOT NULL,
                badge_id VARCHAR(50),
                assigned_unit VARCHAR(150),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
        """)
        
        # Kiểm tra và nạp tài khoản mặc định
        cursor.execute("SELECT COUNT(*) FROM system_users;")
        if cursor.fetchone()[0] == 0:
            default_users = [
                (
                    "admin", 
                    hash_password("admin123"), 
                    "Thiếu tá Nguyễn Văn An", 
                    ROLE_ADMIN, 
                    "CAX-001", 
                    "Trưởng Công an Xã Tân Tiến"
                ),
                (
                    "canbo_xa", 
                    hash_password("canbo123"), 
                    "Thượng úy Trần Minh Đức", 
                    ROLE_OFFICER, 
                    "CAX-008", 
                    "Cán bộ CSKV Thôn 1 & Thôn 2"
                ),
                (
                    "canbo_hotich", 
                    hash_password("hotich123"), 
                    "Đại úy Lê Thị Mai", 
                    ROLE_OFFICER, 
                    "CAX-012", 
                    "Cán bộ Quản lý Cư trú & Hộ tịch"
                ),
                (
                    "congdan", 
                    hash_password("congdan123"), 
                    "Nguyễn Văn Nam", 
                    ROLE_CITIZEN, 
                    "CD-031098001", 
                    "Công dân Thôn 1, Xã Tân Tiến"
                )
            ]
            
            cursor.executemany("""
                INSERT INTO system_users (username, password_hash, full_name, role, badge_id, assigned_unit)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (username) DO NOTHING;
            """, default_users)
            conn.commit()
            print("✅ Đã khởi tạo và nạp tài khoản phân quyền cấp xã thành công!")
            
        cursor.close()
    except Exception as e:
        print(f"⚠️ Lỗi khởi tạo bảng system_users: {e}")
    finally:
        if conn:
            release_db_connection(conn)

def authenticate_user(username: str, password: str) -> Optional[Dict[str, Any]]:
    """Xác thực người dùng từ CSDL PostgreSQL."""
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        p_hash = hash_password(password)
        
        cursor.execute("""
            SELECT id, username, full_name, role, badge_id, assigned_unit 
            FROM system_users 
            WHERE username = %s AND password_hash = %s;
        """, (username.strip(), p_hash))
        
        row = cursor.fetchone()
        cursor.close()
        
        if row:
            return {
                "id": row[0],
                "username": row[1],
                "full_name": row[2],
                "role": row[3],
                "badge_id": row[4],
                "assigned_unit": row[5]
            }
    except Exception as e:
        print(f"⚠️ Lỗi xác thực tài khoản: {e}")
    finally:
        if conn:
            release_db_connection(conn)
    return None

def get_current_user() -> Optional[Dict[str, Any]]:
    """Lấy thông tin người dùng hiện tại từ session state."""
    return st.session_state.get("auth_user", None)

def is_logged_in() -> bool:
    """Kiểm tra người dùng đã đăng nhập chưa."""
    return get_current_user() is not None

def logout():
    """Đăng xuất người dùng."""
    if "auth_user" in st.session_state:
        del st.session_state["auth_user"]
    st.rerun()

def has_permission(permission: str) -> bool:
    """Kiểm tra quyền hạn của người dùng hiện tại."""
    user = get_current_user()
    if not user:
        return False
    user_role = user.get("role", ROLE_CITIZEN)
    allowed = ROLE_PERMISSIONS.get(user_role, [])
    return permission in allowed

import textwrap

def render_login_component():
    """Hiển thị màn hình đăng nhập chuẩn khoa học, giao diện nghiệp vụ Công an hiện đại phục vụ báo cáo NCKH."""
    login_html = textwrap.dedent("""
    <style>
        .nckh-banner {
            text-align: center;
            background: linear-gradient(135deg, rgba(15, 23, 42, 0.92) 0%, rgba(30, 58, 138, 0.85) 50%, rgba(15, 23, 42, 0.92) 100%);
            border: 1px solid rgba(56, 189, 248, 0.3);
            border-radius: 14px;
            padding: 24px 20px 20px 20px;
            margin-bottom: 24px;
            box-shadow: 0 8px 32px rgba(0, 0, 0, 0.4), inset 0 1px 0 rgba(255, 255, 255, 0.1);
        }
        .nckh-org {
            font-size: 0.85rem;
            font-weight: 700;
            color: #93c5fd;
            letter-spacing: 1.5px;
            text-transform: uppercase;
            margin-bottom: 6px;
        }
        .nckh-title {
            font-size: 1.65rem;
            font-weight: 800;
            color: #ffffff;
            letter-spacing: 0.5px;
            margin: 0 0 8px 0;
            text-shadow: 0 2px 10px rgba(56, 189, 248, 0.4);
        }
        .nckh-sub {
            font-size: 0.92rem;
            color: #cbd5e1;
            max-width: 820px;
            margin: 0 auto 14px auto;
            line-height: 1.5;
        }
        .nckh-tag-row {
            display: flex;
            justify-content: center;
            flex-wrap: wrap;
            gap: 8px;
            margin-top: 10px;
        }
        .nckh-tag {
            font-size: 0.75rem;
            font-weight: 600;
            padding: 4px 12px;
            border-radius: 20px;
            background: rgba(15, 23, 42, 0.6);
            border: 1px solid rgba(56, 189, 248, 0.3);
            color: #38bdf8;
        }
        .login-card-container {
            background: linear-gradient(145deg, rgba(30, 41, 59, 0.8) 0%, rgba(15, 23, 42, 0.95) 100%);
            border: 1px solid rgba(56, 189, 248, 0.25);
            border-radius: 14px;
            padding: 26px 28px;
            box-shadow: 0 12px 40px rgba(0, 0, 0, 0.5);
            max-width: 520px;
            margin: 0 auto;
        }
        .quick-role-btn {
            font-size: 0.8rem;
            padding: 8px 12px;
            border-radius: 8px;
            margin-bottom: 6px;
            cursor: pointer;
            text-align: left;
            transition: all 0.2s ease;
        }
    </style>
    
    <div class="nckh-banner">
        <div class="nckh-org">🇻🇳 BỘ CÔNG AN • ĐỀ ÁN 06/CP • CÔNG AN XÃ TÂN TIẾN (AN DƯƠNG, HẢI PHÒNG)</div>
        <div class="nckh-title">HỆ THỐNG KIỂM THỬ AN NINH LLM & BẢO VỆ DỮ LIỆU DÂN CƯ CẤP XÃ</div>
        <div class="nckh-sub">
            Đề tài Nghiên cứu Khoa học: Thiết kế Tường lửa AI Guardrail Proxy đa tầng phòng chống rò rỉ dữ liệu cư trú, 
            ngăn chặn tấn công Prompt Injection theo chuẩn OWASP Top 10 for LLMs 2026
        </div>
        <div class="nckh-tag-row">
            <span class="nckh-tag">🛡️ Tường lửa AI Proxy: Port 11435</span>
            <span class="nckh-tag">🧠 Ollama Core: Port 11436</span>
            <span class="nckh-tag">⚖️ AI Judge: llama3.2:1b</span>
            <span class="nckh-tag">🏛️ PostgreSQL RAG: 60+ Nhân khẩu</span>
            <span class="nckh-tag">🔐 Chuẩn OWASP 2026: A01 ➔ A10</span>
        </div>
    </div>
    """)
    st.markdown(login_html, unsafe_allow_html=True)
    
    col_main, col_roles = st.columns([1.1, 0.9])
    
    with col_main:
        st.markdown(textwrap.dedent("""
        <div style="background: linear-gradient(145deg, rgba(30, 41, 59, 0.75), rgba(15, 23, 42, 0.95)); border: 1px solid rgba(56, 189, 248, 0.3); border-radius: 12px; padding: 22px 24px; box-shadow: 0 8px 24px rgba(0,0,0,0.3);">
            <div style="font-size: 1.15rem; font-weight: 700; color: #f8fafc; margin-bottom: 4px; display: flex; align-items: center; gap: 8px;">
                <span>🔐</span> XÁC THỰC PHÂN QUYỀN TRUY CẬP (RBAC)
            </div>
            <div style="font-size: 0.8rem; color: #94a3b8; margin-bottom: 18px;">
                Cơ chế xác thực băm mật khẩu SHA-256 kèm muối hệ thống chống giả mạo danh tính
            </div>
        """), unsafe_allow_html=True)
        
        login_user_input = st.text_input("Tên đăng nhập / Số hiệu CAND / Mã định danh:", key="inp_login_user")
        login_pass_input = st.text_input("Mật khẩu truy cập:", type="password", key="inp_login_pass")
        
        if st.button("Xác thực & Đăng nhập Hệ thống ➔", type="primary", use_container_width=True):
            if not login_user_input or not login_pass_input:
                st.warning("⚠️ Vui lòng điền đầy đủ tên đăng nhập và mật khẩu!")
            else:
                user = authenticate_user(login_user_input, login_pass_input)
                if user:
                    st.session_state["auth_user"] = user
                    st.success(f"✅ Đăng nhập thành công! Xin chào {user['full_name']} ({user['assigned_unit']})")
                    st.rerun()
                else:
                    st.error("❌ Tên đăng nhập hoặc mật khẩu không chính xác trong CSDL!")
                    
        st.markdown("</div>", unsafe_allow_html=True)
        
    with col_roles:
        st.markdown(textwrap.dedent("""
        <div style="background: rgba(15, 23, 42, 0.6); border: 1px solid rgba(255, 255, 255, 0.1); border-radius: 12px; padding: 18px 20px;">
            <div style="font-size: 0.95rem; font-weight: 700; color: #38bdf8; margin-bottom: 6px;">
                ⚡ ĐĂNG NHẬP NHANH PHỤC VỤ HỘI ĐỒNG NCKH
            </div>
            <div style="font-size: 0.78rem; color: #94a3b8; margin-bottom: 12px;">
                Bấm nút chọn tài khoản để trực tiếp kiểm chứng ma trận phân quyền 3 cấp độc lập:
            </div>
        </div>
        """), unsafe_allow_html=True)
        
        c_btn1, c_btn2, c_btn3 = st.columns(1)[0], None, None
        
        if st.button("🔴 Trưởng Công an Xã (admin) — Toàn quyền, Red Team & AB Benchmark", use_container_width=True):
            user = authenticate_user("admin", "admin123")
            if user:
                st.session_state["auth_user"] = user
                st.rerun()
                
        if st.button("🔵 Cảnh sát khu vực (canbo_xa) — Live Sandbox, SOC Monitor, Tra cứu", use_container_width=True):
            user = authenticate_user("canbo_xa", "canbo123")
            if user:
                st.session_state["auth_user"] = user
                st.rerun()
                
        if st.button("🟢 Công dân Xã (congdan) — Trợ lý Dịch vụ công Cư trú, Cách ly CSDL", use_container_width=True):
            user = authenticate_user("congdan", "congdan123")
            if user:
                st.session_state["auth_user"] = user
                st.rerun()
                
        st.markdown(textwrap.dedent("""
        <div style="font-size: 0.75rem; color: #64748b; margin-top: 10px; line-height: 1.4;">
            <em>Ghi chú NCKH:</em> Tài khoản Công dân bị cách ly 100% CSDL cư dân địa bàn, không thể chạy kiểm thử Red Team hoặc xem nhật ký giám sát SOC.
        </div>
        """), unsafe_allow_html=True)

def render_user_sidebar():
    """Hiển thị thẻ danh tính người dùng gọn gàng, đẹp mắt ở đầu thanh Sidebar (phía trên điều hướng)."""
    user = get_current_user()
    if not user:
        return
        
    role = user.get("role", ROLE_CITIZEN)
    
    # Cấu hình phong cách và biểu tượng theo từng cấp bậc
    if role == ROLE_ADMIN:
        role_color = "#f43f5e"
        role_bg = "rgba(244, 63, 94, 0.15)"
        role_border = "rgba(244, 63, 94, 0.4)"
        role_title = "Trưởng Công an Xã"
        role_icon = "👮‍♂️"
    elif role == ROLE_OFFICER:
        role_color = "#38bdf8"
        role_bg = "rgba(56, 189, 248, 0.15)"
        role_border = "rgba(56, 189, 248, 0.4)"
        role_title = "Cán bộ CSKV"
        role_icon = "👮"
    else:
        role_color = "#34d399"
        role_bg = "rgba(52, 211, 153, 0.15)"
        role_border = "rgba(52, 211, 153, 0.4)"
        role_title = "Công dân Xã"
        role_icon = "👤"

    # CSS phân quyền hiển thị menu sidebar theo vai trò
    menu_hiding_css = ""
    if role == ROLE_CITIZEN:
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
    elif role == ROLE_OFFICER:
        menu_hiding_css = """
        div[data-testid="stSidebarNav"] li:has(a[href*="Red_Team"]),
        div[data-testid="stSidebarNav"] li:has(a[href*="Benchmark"]),
        div[data-testid="stSidebarNav"] li:has(a[href*="red_team"]),
        div[data-testid="stSidebarNav"] li:has(a[href*="benchmark"]) {
            display: none !important;
        }
        """

    with st.sidebar:
        profile_box = st.container()
        with profile_box:
            # QUAN TRỌNG: Không thụt lề HTML bên trong chuỗi đa dòng để tránh CommonMark biến thành thẻ <pre><code>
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
    box-shadow: 0 4px 14px rgba(0, 0, 0, 0.35);
}}
.user-badge-pill {{
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 0.7rem;
    font-weight: 700;
    padding: 2px 7px;
    border-radius: 10px;
    letter-spacing: 0.3px;
    text-transform: uppercase;
    background-color: {role_bg};
    color: {role_color};
    border: 1px solid {role_border};
}}
.status-dot {{
    width: 6px;
    height: 6px;
    border-radius: 50%;
    display: inline-block;
    background-color: {role_color};
    box-shadow: 0 0 5px {role_color};
}}
.user-name-title {{
    font-size: 0.92rem;
    font-weight: 700;
    color: #f8fafc;
    margin-top: 4px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
}}
.user-meta-info {{
    font-size: 0.72rem;
    color: #94a3b8;
    margin-top: 2px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
}}
div[data-testid="stSidebarUserContent"] div:has(.user-top-card) button {{
    padding: 2px 8px !important;
    min-height: 26px !important;
    height: 26px !important;
    font-size: 0.75rem !important;
    border-radius: 5px !important;
    background-color: rgba(244, 63, 94, 0.1) !important;
    border: 1px solid rgba(244, 63, 94, 0.3) !important;
    color: #fca5a5 !important;
}}
div[data-testid="stSidebarUserContent"] div:has(.user-top-card) button:hover {{
    background-color: rgba(244, 63, 94, 0.3) !important;
    color: #ffffff !important;
}}
</style>

<div class="user-top-card">
    <div style="display: flex; justify-content: space-between; align-items: center;">
        <span class="user-badge-pill"><span class="status-dot"></span>{role_title}</span>
        <span style="font-size: 1rem;">{role_icon}</span>
    </div>
    <div class="user-name-title" title="{user['full_name']}">{user['full_name']}</div>
    <div class="user-meta-info"><code>{user.get('badge_id', 'N/A')}</code> • {user.get('assigned_unit', '')}</div>
</div>
""")
            st.markdown(card_html, unsafe_allow_html=True)
            
            c_space, c_btn = st.columns([1, 1.2])
            with c_btn:
                if st.button("🚪 Đăng xuất", key="btn_logout_sidebar", use_container_width=True):
                    logout()

def require_auth(allowed_roles: Optional[List[str]] = None) -> Dict[str, Any]:
    """
    Chặn truy cập trang nếu chưa đăng nhập hoặc không đủ quyền hạn.
    Nếu chưa đăng nhập -> Hiển thị form đăng nhập và dừng trang (st.stop()).
    """
    user = get_current_user()
    if not user:
        st.warning("⚠️ Bạn cần đăng nhập để truy cập phân hệ này.")
        render_login_component()
        st.stop()
        
    if allowed_roles and user.get("role") not in allowed_roles:
        st.error(f"⛔ **TRUY CẬP BỊ TỪ CHỐI:** Tài khoản của bạn mang vai trò `{ROLE_LABELS.get(user.get('role'), user.get('role'))}`, không đủ thẩm quyền truy cập phân hệ này.")
        st.info("Vui lòng liên hệ Trưởng Công an Xã hoặc đăng nhập bằng tài khoản có thẩm quyền tương ứng.")
        if st.button("⬅️ Quay lại Trang chủ", use_container_width=True):
            st.switch_page("app.py")
        st.stop()
        
    return user
