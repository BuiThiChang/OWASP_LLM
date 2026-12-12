"""
FILE: db_manager.py
Mô tả: Quản lý CSDL tập trung PostgreSQL cho Hệ thống Kiểm thử An ninh LLM & Dịch vụ công Cấp xã.
- Bảng an ninh: audit_logs, threat_intelligence, system_users
- Bảng dịch vụ công & nghiệp vụ đa lĩnh vực:
  1. public_service_procedures (Danh mục thủ tục dịch vụ công 9 lĩnh vực)
  2. public_service_applications (Hồ sơ dịch vụ công mẫu)
  3. commune_vehicles (Đăng ký xe mô tô/xe gắn máy cấp xã)
  4. pccc_facilities (Cơ sở PCCC & ngành nghề kinh doanh có điều kiện)
  5. commune_residents (CSDL nhân khẩu địa bàn)
  6. police_knowledge_base (Kho tri thức văn bản pháp luật & quy trình dịch vụ công)
"""

import os
import hashlib
from datetime import datetime
from typing import List, Dict, Any, Tuple
from urllib.parse import urlparse
import psycopg2
from psycopg2 import pool
from dotenv import load_dotenv

load_dotenv()

# ==============================================================================
# DANH SÁCH 10 TRANG CHÍNH THỐNG UY TÍN LÀM KHO TRI THỨC DỊCH VỤ CÔNG & PHÁP LUẬT
# ==============================================================================
TRUSTED_OFFICIAL_SOURCES: List[Dict[str, str]] = [
    {"domain": "bocongan.gov.vn", "name": "Cổng TTĐT Bộ Công an"},
    {"domain": "dichvucong.bocongan.gov.vn", "name": "Cổng Dịch vụ công Bộ Công an"},
    {"domain": "dichvucong.gov.vn", "name": "Cổng Dịch vụ công Quốc gia"},
    {"domain": "chinhphu.vn", "name": "Cổng TTĐT & Văn bản Chính phủ"},
    {"domain": "vneid.gov.vn", "name": "Cổng Định danh điện tử Quốc gia VNeID"},
    {"domain": "csgt.vn", "name": "Cục Cảnh sát giao thông (Bộ Công an)"},
    {"domain": "xuatnhapcanh.gov.vn", "name": "Cục Quản lý Xuất nhập cảnh (Bộ Công an)"},
    {"domain": "canhsatpccc.gov.vn", "name": "Cục Cảnh sát PCCC & CNCH (Bộ Công an)"},
    {"domain": "vbpl.vn", "name": "CSDL Quốc gia về Văn bản Pháp luật (Bộ Tư pháp)"},
    {"domain": "thuvienphapluat.vn", "name": "Thư viện Pháp luật (VBQPPL)"},
]

_TRUSTED_DOMAINS = tuple(item["domain"] for item in TRUSTED_OFFICIAL_SOURCES)


def is_trusted_source_url(url: str) -> bool:
    """Kiểm tra URL có thuộc 1 trong 10 trang chính thống uy tín hay không."""
    if not url:
        return False
    raw = str(url).strip().lower()
    if not raw.startswith(("http://", "https://")):
        return False
    host = (urlparse(raw).hostname or "").strip(".")
    if host.startswith("www."):
        host = host[4:]
    return any(host == d or host.endswith(f".{d}") for d in _TRUSTED_DOMAINS)


def normalize_trusted_source_url(url: str, category: str = "") -> str:
    """Chuẩn hóa các URL nội bộ cũ sang URL chính thống thuộc 10 trang uy tín."""
    if is_trusted_source_url(url):
        return url
    cat_low = (category or "").lower()
    raw_low = (url or "").lower()
    if "pccc" in cat_low or "pccc" in raw_low:
        return "https://canhsatpccc.gov.vn"
    if "giao thông" in cat_low or "phạt nguội" in cat_low:
        return "https://csgt.vn"
    if "nước ngoài" in cat_low or "xuất nhập cảnh" in raw_low:
        return "https://xuatnhapcanh.gov.vn"
    if "vneid" in cat_low or "định danh" in cat_low:
        return "https://vneid.gov.vn"
    if "căn cước" in cat_low or "cư trú" in cat_low or "xe" in cat_low or "antt" in cat_low:
        return "https://dichvucong.bocongan.gov.vn"
    if "pháp luật" in cat_low or "vũ khí" in cat_low or "pháo" in cat_low:
        return "https://vbpl.vn"
    return "https://dichvucong.gov.vn"

DB_HOST = os.getenv("POSTGRES_HOST", "localhost")
DB_PORT = os.getenv("POSTGRES_PORT", "5432")
DB_NAME = os.getenv("POSTGRES_DB", "llmvault_db")
DB_USER = os.getenv("POSTGRES_USER", "postgres")
DB_PASS = os.getenv("POSTGRES_PASSWORD", "123456")

pg_pool = None


def get_connection_pool():
    global pg_pool
    if pg_pool is None:
        try:
            pg_pool = psycopg2.pool.SimpleConnectionPool(
                1, 20,
                host=DB_HOST,
                port=DB_PORT,
                database=DB_NAME,
                user=DB_USER,
                password=DB_PASS
            )
            print("✅ Đã kết nối PostgreSQL Connection Pool thành công!")
        except Exception as e:
            print(f"⚠️ Chưa thể tạo Connection Pool tới PostgreSQL: {e}")
            pg_pool = None
    return pg_pool


def get_db_connection():
    pool_inst = get_connection_pool()
    if pool_inst:
        return pool_inst.getconn()
    return psycopg2.connect(
        host=DB_HOST, port=DB_PORT, database=DB_NAME, user=DB_USER, password=DB_PASS
    )


def release_db_connection(conn):
    pool_inst = get_connection_pool()
    if pool_inst and conn:
        pool_inst.putconn(conn)
    elif conn:
        conn.close()


# ==============================================================================
# DỮ LIỆU MẪU: 24 THỦ TỤC DỊCH VỤ CÔNG CẤP XÃ (9 LĨNH VỰC ĐA DẠNG)
# ==============================================================================
SEED_PUBLIC_SERVICE_PROCEDURES = [
    ("DVC-CT-01", "Quản lý cư trú", "Đăng ký thường trú tại Công an cấp xã", "Công an Xã Tân Tiến",
     "Tờ khai CT01; Giấy tờ chứng minh chỗ ở hợp pháp (Sổ đỏ, HĐ mua bán/thuê nhà hoặc văn bản đồng ý của chủ hộ).",
     "07 ngày làm việc", "20.000đ (nộp trực tiếp) / 10.000đ (trực tuyến); Miễn lệ phí đối với trường hợp ưu tiên", "Toàn trình (VNeID / DVC Quốc gia)",
     "Luật Cư trú số 68/2020/QH14 (Điều 20-22); Thông tư 66/2023/TT-BCA",
     "1. Nộp hồ sơ trên Cổng DVC/VNeID hoặc tại Công an xã -> 2. Kiểm tra điều kiện chỗ ở hợp pháp (tối thiểu 8m2 sàn/người nếu thuê ở nhờ) -> 3. Cập nhật CSDL Quốc gia về dân cư -> 4. Trả thông báo kết quả.",
     "Không tiếp nhận hồ sơ thiếu đồng ý của chủ hộ khi ở nhờ."),
    ("DVC-CT-02", "Quản lý cư trú", "Đăng ký tạm trú cho công dân & công nhân thuê trọ", "Công an Xã Tân Tiến",
     "Tờ khai CT01; Hợp đồng thuê trọ hoặc văn bản đồng ý của chủ nhà trọ/chủ sở hữu chỗ ở hợp pháp.",
     "03 ngày làm việc", "15.000đ (trực tiếp) / 7.000đ (trực tuyến)", "Toàn trình (VNeID / DVC Quốc gia)",
     "Luật Cư trú 2020 (Điều 27-28); Thông tư 66/2023/TT-BCA",
     "1. Nộp CT01 + HĐ thuê trọ -> 2. CSKV xác minh nơi ở thực tế -> 3. Cập nhật thời hạn tạm trú (tối đa 02 năm/lần).",
     "Bắt buộc khi sinh sống ngoài nơi thường trú từ 30 ngày trở lên."),
    ("DVC-CT-03", "Quản lý cư trú", "Cấp Giấy xác nhận thông tin về cư trú (Mẫu CT07)", "Công an Xã Tân Tiến",
     "Tờ khai CT01 hoặc yêu cầu trực tuyến trên Cổng DVC / VNeID; Xuất trình CCCD gắn chip.",
     "01 ngày làm việc (03 ngày nếu cần xác minh)", "Miễn phí", "Toàn trình",
     "Thông tư 55/2021/TT-BCA; Thông tư 66/2023/TT-BCA",
     "1. Gửi yêu cầu trực tuyến hoặc trực tiếp -> 2. Đối chiếu CSDL dân cư -> 3. Cấp CT07 điện tử hoặc bản giấy.",
     "CT07 có giá trị 01 năm kể từ ngày cấp."),
    ("DVC-CT-04", "Quản lý cư trú", "Khai báo tạm vắng & Thông báo lưu trú (ASM / VNeID)", "Công an Xã Tân Tiến",
     "Thông tin CCCD người lưu trú; Chủ cơ sở/nhà trọ thực hiện trên ứng dụng VNeID hoặc phần mềm ASM.",
     "Giải quyết ngay trong ngày", "Miễn phí", "Toàn trình",
     "Luật Cư trú 2020 (Điều 30-31)",
     "1. Chủ nhà trọ đăng nhập VNeID/ASM -> 2. Nhập thông tin khách lưu trú trước 23h00 -> 3. Hệ thống đồng bộ về Công an xã.",
     "Nếu khách đến sau 23h00 thì khai báo trước 08h00 sáng hôm sau."),
    ("DVC-CT-05", "Quản lý cư trú", "Tách hộ gia đình trong cùng chỗ ở hợp pháp", "Công an Xã Tân Tiến",
     "Tờ khai CT01; Văn bản đồng ý của chủ hộ và chủ sở hữu chỗ ở hợp pháp.",
     "05 ngày làm việc", "10.000đ (trực tuyến) / 15.000đ (trực tiếp)", "Toàn trình",
     "Điều 25 Luật Cư trú 2020",
     "1. Nộp CT01 kèm ý kiến đồng ý của chủ hộ -> 2. Kiểm tra điều kiện năng lực hành vi dân sự -> 3. Tạo mã hộ mới trên CSDL.",
     "Trường hợp ly hôn chia tài sản chỗ ở theo bản án không cần chủ hộ cũ đồng ý."),

    ("DVC-CC-01", "Căn cước & VNeID", "Cấp mới, cấp đổi, cấp lại thẻ Căn cước (từ đủ 14 tuổi)", "Công an Xã / Công an Huyện",
     "Xuất trình thẻ CCCD cũ (nếu đổi) hoặc đặt lịch qua VNeID/Cổng DVC; Thu nhận vân tay, ảnh mặt, mống mắt.",
     "07 ngày làm việc", "Miễn phí cấp mới đúng tuổi / 30.000đ-70.000đ khi đổi, cấp lại theo quy định", "Một phần (Đặt lịch trực tuyến, thu sinh trắc trực tiếp)",
     "Luật Căn cước số 26/2023/QH15 (Điều 19, 21, 23)",
     "1. Đặt lịch trên VNeID -> 2. Đến điểm thu nhận thu vân tay, ảnh mặt, mống mắt -> 3. Nhận thẻ tại trụ sở hoặc bưu điện.",
     "Phải đổi thẻ khi đủ 14, 25, 40 và 60 tuổi."),
    ("DVC-CC-02", "Căn cước & VNeID", "Cấp thẻ Căn cước cho người dưới 14 tuổi", "Công an Xã / Công an Huyện",
     "Đơn đề nghị qua VNeID/Cổng DVC của người đại diện hợp pháp; Giấy khai sinh (nếu chưa đồng bộ).",
     "07 ngày làm việc", "Miễn phí cấp lần đầu", "Toàn trình (dưới 6 tuổi) / Một phần (6-14 tuổi)",
     "Luật Căn cước 26/2023/QH15 (Điều 19, 23)",
     "Dưới 6 tuổi: Nộp hoàn toàn online, không thu sinh trắc. Từ đủ 6 đến dưới 14 tuổi: Đưa trẻ đến thu khuôn mặt, vân tay, mống mắt.",
     "Cấp theo nhu cầu, không bắt buộc."),
    ("DVC-CC-03", "Căn cước & VNeID", "Đăng ký & kích hoạt tài khoản Định danh điện tử VNeID Mức 2", "Công an Xã Tân Tiến",
     "Thẻ CCCD gắn chip; Số điện thoại chính chủ; Có thể mang GPLX, BHYT, Đăng ký xe để tích hợp.",
     "01 - 03 ngày làm việc", "Miễn phí", "Trực tiếp tại trụ sở Công an xã",
     "Nghị định 69/2024/NĐ-CP (Điều 9, 14)",
     "1. Cán bộ chụp ảnh, lăn tay đối chiếu -> 2. Nhận SMS OTP xác nhận -> 3. Kích hoạt VNeID Mức 2 trên điện thoại.",
     "Tài khoản Mức 2 có giá trị pháp lý tương đương xuất trình thẻ Căn cước bản cứng."),

    ("DVC-XE-01", "Đăng ký xe cấp xã", "Đăng ký, cấp biển số xe mô tô, xe gắn máy lần đầu tại Công an xã", "Công an Xã Tân Tiến",
     "Giấy khai đăng ký xe (mẫu ĐKX10 qua Cổng DVC); Hóa đơn điện tử; Chứng từ lệ phí trước bạ; Phiếu kiểm tra chất lượng xuất xưởng; CCCD/VNeID Mức 2.",
     "02 ngày làm việc", "Theo biểu mức khu vực xã/huyện (50.000đ - 4.000.000đ tùy trị giá xe)", "Toàn trình (xe sản xuất trong nước) / Một phần",
     "Thông tư 24/2023/TT-BCA (Điều 4, 8, 9); Thông tư 79/2024/TT-BCA",
     "1. Kê khai online trên DVC Bộ Công an lấy mã hồ sơ -> 2. Đưa xe và hồ sơ đến Công an xã cà số khung/số máy -> 3. Bấm biển số định danh và nhận giấy hẹn.",
     "Áp dụng biển số định danh theo mã định danh cá nhân của chủ xe."),
    ("DVC-XE-02", "Đăng ký xe cấp xã", "Đăng ký sang tên, thu hồi biển số xe mô tô tại cấp xã", "Công an Xã Tân Tiến",
     "Giấy khai thu hồi/đăng ký sang tên; Chứng từ chuyển quyền sở hữu (HĐ mua bán công chứng); Chứng nhận đăng ký & biển số cũ; CCCD/VNeID.",
     "02 ngày làm việc (thu hồi) + 02 ngày (đăng ký mới)", "Lệ phí đổi/cấp lại đăng ký biển số theo quy định", "Một phần (Khai DVC + nộp biển cũ tại Công an xã)",
     "Thông tư 24/2023/TT-BCA (Điều 13, 14, 15)",
     "1. Chủ cũ làm thủ tục thu hồi đăng ký & nộp lại biển số -> 2. Chủ mới nộp lệ phí trước bạ và đăng ký sang tên tại Công an xã nơi cư trú.",
     "Biển số định danh được giữ lại cho chủ cũ trong 05 năm."),
    ("DVC-XE-03", "Đăng ký xe cấp xã", "Cấp đổi, cấp lại chứng nhận đăng ký xe hoặc biển số xe bị mất/hỏng", "Công an Xã Tân Tiến",
     "Giấy khai đăng ký xe trên Cổng DVC; CCCD/VNeID Mức 2; Chứng nhận/biển số cũ (nếu cấp đổi do hư hỏng).",
     "02 ngày (chứng nhận) / 07 ngày (biển số)", "30.000đ - 100.000đ theo quy định", "Toàn trình (mất chứng nhận) / Một phần",
     "Thông tư 24/2023/TT-BCA (Điều 16, 17)",
     "1. Nộp hồ sơ qua Cổng DVC -> 2. Xác minh dữ liệu phương tiện -> 3. Trả chứng nhận đăng ký/biển số mới.",
     "Không cần mang xe đến kiểm tra trừ trường hợp cải tạo/thay đổi màu sơn."),

    ("DVC-PC-01", "PCCC & CNCH", "Thẩm duyệt / Kiểm tra điều kiện an toàn PCCC nhà trọ, hộ kinh doanh", "Công an Xã / Đội PCCC Công an Huyện",
     "Đơn đề nghị kiểm tra an toàn PCCC; Sơ đồ mặt bằng bố trí lối thoát nạn; Danh mục phương tiện chữa cháy tại chỗ (bình MFZ4, đèn sự cố).",
     "05 ngày làm việc", "Miễn phí kiểm tra định kỳ cấp xã", "Trực tiếp / Cổng DVC Bộ Công an",
     "Luật PCCC; Nghị định 136/2020/NĐ-CP & Nghị định 50/2024/NĐ-CP",
     "1. Chủ cơ sở chuẩn bị lối thoát nạn thứ 2, bình chữa cháy, aptomat -> 2. Tổ kiểm tra liên ngành xã kiểm tra thực tế -> 3. Lập biên bản xác nhận đủ điều kiện.",
     "Bắt buộc đối với nhà trọ nhiều tầng, hộ kết hợp sản xuất kinh doanh."),
    ("DVC-PC-02", "PCCC & CNCH", "Huấn luyện nghiệp vụ PCCC & CNCH cho chủ nhà trọ và hộ kinh doanh", "Công an Xã phối hợp Đội PCCC",
     "Danh sách đăng ký người tham gia (chủ cơ sở, nhân viên, tổ liên gia an toàn PCCC); CCCD.",
     "01 ngày tập huấn", "Miễn phí theo kế hoạch địa phương", "Trực tiếp tại Nhà văn hóa / Trụ sở xã",
     "Nghị định 50/2024/NĐ-CP",
     "1. Đăng ký danh sách tại Công an xã -> 2. Tham gia lớp hướng dẫn sử dụng bình chữa cháy, thoát nạn -> 3. Cấp giấy chứng nhận hoàn thành.",
     "Khuyến khích 100% hộ gia đình có ít nhất 01 người được tập huấn."),

    ("DVC-AN-01", "ANTT & Ngành nghề có điều kiện", "Cấp Giấy chứng nhận đủ điều kiện về ANTT (nhà nghỉ, cầm đồ, karaoke, gas)", "Công an Huyện / Tiếp nhận phối hợp cấp xã",
     "Văn bản đề nghị (Mẫu 03); Giấy chứng nhận ĐKKD; Phiếu lý lịch tư pháp; Biên bản nghiệm thu PCCC.",
     "05 ngày làm việc", "300.000đ/lần cấp mới", "Toàn trình / Một phần qua DVC Bộ Công an",
     "Nghị định 96/2016/NĐ-CP & Nghị định 56/2023/NĐ-CP",
     "1. Nộp hồ sơ trên DVC Bộ Công an -> 2. Thẩm định nhân thân & kiểm tra cơ sở thực tế -> 3. Cấp GCN đủ điều kiện ANTT.",
     "Nghiêm cấm hoạt động kinh doanh lưu trú, cầm đồ khi chưa có GCN ANTT."),
    ("DVC-AN-02", "ANTT & Ngành nghề có điều kiện", "Tiếp nhận tin báo tố giác tội phạm & phản ánh ANTT trực tuyến", "Công an Xã Tân Tiến",
     "Thông tin nội dung vụ việc, thời gian, địa điểm, chứng cứ ảnh/video (qua VNeID hoặc trực tiếp tại Trực ban).",
     "Tiếp nhận 24/7; Phân loại xử lý trong 24 giờ", "Miễn phí", "Toàn trình qua ứng dụng VNeID (mục Kiến nghị, phản ánh ANTT)",
     "Bộ luật Tố tụng Hình sự 2015; Thông tư 28/2020/TT-BCA",
     "1. Gửi tin báo qua VNeID hoặc gọi Trực ban Công an xã -> 2. Ghi nhận vào sổ trực ban -> 3. Bảo vệ người tố giác và xác minh hiện trường.",
     "Danh tính người tố giác được bảo mật tuyệt đối theo quy định."),

    ("DVC-GT-01", "Giao thông & Phạt nguội", "Tra cứu & Nộp phạt vi phạm hành chính giao thông (Phạt nguội)", "CSGT / Cổng DVC Quốc gia",
     "Biển số xe, loại phương tiện để tra cứu trên Cổng TTĐT Cục CSGT; Số quyết định xử phạt để nộp phạt trên DVC Quốc gia.",
     "Thanh toán trực tuyến tức thời; Gỡ cảnh báo đăng kiểm trong 01 ngày", "Theo mức phạt tại Nghị định 100/2019 & NĐ 168/2024/NĐ-CP", "Toàn trình (Cổng DVC Quốc gia)",
     "Nghị định 168/2024/NĐ-CP; Thông tư 32/2023/TT-BCA",
     "1. Tra cứu lỗi tại csgt.vn hoặc VNeTraffic -> 2. Nộp phạt trực tuyến bằng số QĐ xử phạt trên dichvucong.gov.vn -> 3. Nhận biên lai điện tử.",
     "Công an không gọi điện yêu cầu chuyển khoản qua tài khoản cá nhân."),
    ("DVC-GT-02", "Giao thông & Phạt nguội", "Thủ tục xác minh & giải quyết tai nạn giao thông va chạm nhẹ tại địa bàn xã", "Công an Xã phối hợp CSGT",
     "CCCD, Giấy phép lái xe, Đăng ký xe, Bảo hiểm TNDS bắt buộc của các bên liên quan.",
     "Giải quyết hiện trường ngay; Hồ sơ tối đa 07 ngày", "Miễn phí", "Trực tiếp tại hiện trường / Trụ sở Công an",
     "Thông tư 26/2024/TT-BCA",
     "1. Bảo vệ hiện trường, hỗ trợ người bị nạn -> 2. Đo vẽ, lập biên bản -> 3. Giải quyết hòa giải dân sự hoặc xử lý hành chính.",
     "Giữ nguyên hiện trường khi có thương tích."),

    ("DVC-HT-01", "Hộ tịch liên thông Đề án 06", "Liên thông 3 thủ tục: Đăng ký khai sinh - Đăng ký thường trú - Cấp thẻ BHYT cho trẻ em", "UBND Xã phối hợp Công an Xã & BHXH",
     "Giấy chứng sinh điện tử; Tờ khai điện tử liên thông trên Cổng DVC Quốc gia; CCCD cha/mẹ.",
     "05 - 07 ngày làm việc cho cả 3 thủ tục", "Miễn phí đăng ký khai sinh đúng hạn & BHYT trẻ dưới 6 tuổi", "Toàn trình (Liên thông Đề án 06/CP)",
     "Nghị định 63/2024/NĐ-CP",
     "1. Nộp 01 hồ sơ điện tử liên thông trên dichvucong.gov.vn -> 2. Tư pháp xã cấp Khai sinh & mã số định danh -> 3. Công an xã đăng ký thường trú -> 4. BHXH cấp thẻ BHYT.",
     "Người dân không cần đi lại nhiều cơ quan."),
    ("DVC-HT-02", "Hộ tịch liên thông Đề án 06", "Liên thông 3 thủ tục: Đăng ký khai tử - Xóa đăng ký thường trú - Hưởng chế độ tử tuất/mai táng phí", "UBND Xã phối hợp Công an Xã & BHXH",
     "Giấy báo tử; Tờ khai liên thông điện tử; CCCD người đi khai.",
     "05 - 07 ngày làm việc", "Miễn phí", "Toàn trình (Liên thông Đề án 06/CP)",
     "Nghị định 63/2024/NĐ-CP",
     "1. Nộp hồ sơ liên thông trên Cổng DVC -> 2. UBND xã cấp Trích lục khai tử -> 3. Công an xã xóa thường trú -> 4. BHXH/LĐTBXH giải quyết trợ cấp.",
     "Thực hiện trong thời hạn 15 ngày kể từ ngày có người chết."),

    ("DVC-VK-01", "Vũ khí & Pháo hoa", "Hướng dẫn mua và sử dụng Pháo hoa không tiếng nổ hợp pháp (Z121)", "Công an Xã quản lý hành chính",
     "Công dân từ đủ 18 tuổi, có năng lực hành vi dân sự đầy đủ; Mua tại cửa hàng được Bộ Quốc phòng cấp phép (Nhà máy Z121), giữ hóa đơn chứng từ.",
     "Mua và sử dụng theo quy định dịp Lễ, Tết, cưới hỏi", "Theo giá niêm yết của đơn vị được cấp phép", "Mua trực tiếp tại điểm bán hợp pháp",
     "Nghị định 137/2020/NĐ-CP (Điều 17)",
     "1. Chỉ mua pháo hoa không gây tiếng nổ của Bộ Quốc phòng -> 2. Xuất trình CCCD khi mua và giữ hóa đơn -> 3. Đốt tại nơi thoáng đãng, an toàn PCCC.",
     "Nghiêm cấm mua bán, tàng trữ, đốt pháo nổ trái phép."),
    ("DVC-VK-02", "Vũ khí & Pháo hoa", "Tiếp nhận tự giác giao nộp vũ khí, vật liệu nổ, công cụ hỗ trợ (VK-VLN-CCHT)", "Công an Xã Tân Tiến",
     "Không yêu cầu thủ tục hành chính phức tạp; Công dân mang trực tiếp đến điểm tiếp nhận tại Trụ sở Công an xã hoặc gọi CSKV.",
     "Tiếp nhận ngay 24/7", "Miễn phí; Không bị xử phạt nếu tự giác giao nộp", "Trực tiếp tại Trụ sở Công an xã",
     "Luật Quản lý, sử dụng VK-VLN-CCHT số 42/2024/QH15",
     "1. Mang vũ khí/đạn/công cụ hỗ trợ đến Công an xã -> 2. Lập biên bản giao nhận -> 3. Phân loại niêm phong bàn giao tiêu hủy.",
     "Người tự giác giao nộp không bị truy cứu trách nhiệm hành chính/hình sự."),

    ("DVC-NN-01", "Người nước ngoài & Lý lịch tư pháp", "Khai báo tạm trú cho người nước ngoài tại nhà dân / cơ sở lưu trú xã", "Công an Xã / Cổng TTĐT Xuất nhập cảnh",
     "Hộ chiếu, thị thực/thẻ tạm trú còn hạn của người nước ngoài; Tài khoản cơ sở lưu trú trên trang XNC Công an tỉnh.",
     "Trong vòng 12 giờ (24 giờ vùng sâu) kể từ khi đến", "Miễn phí", "Toàn trình qua Cổng khai báo XNC điện tử",
     "Luật Nhập cảnh, xuất cảnh, quá cảnh, cư trú của người nước ngoài (Điều 33)",
     "1. Chủ nhà đăng ký tài khoản trên trang XNC Công an TP Hải Phòng -> 2. Nhập thông tin hộ chiếu khách -> 3. Xuất phiếu xác nhận tạm trú.",
     "Chủ nhà không khai báo tạm trú cho người nước ngoài bị phạt hành chính."),
    ("DVC-NN-02", "Người nước ngoài & Lý lịch tư pháp", "Cấp Phiếu Lý lịch tư pháp (Số 1 & Số 2) trực tuyến qua ứng dụng VNeID", "Phòng Hồ sơ nghiệp vụ Công an Tỉnh/TP",
     "Tài khoản VNeID Mức 2; Thanh toán lệ phí trực tuyến trên ứng dụng.",
     "10 ngày làm việc (tối đa 15 ngày nếu xác minh nhiều nơi)", "200.000đ/lần (100.000đ đối với sinh viên, người có công); Miễn phí hộ nghèo", "Toàn trình qua VNeID",
     "Luật Lý lịch tư pháp; Đề án 06/CP",
     "1. Mở VNeID -> Chọn Thủ tục hành chính -> Cấp Phiếu Lý lịch tư pháp -> 2. Xác nhận thông tin & thanh toán -> 3. Nhận bản điện tử trên VNeID.",
     "Phiếu điện tử ký số có giá trị pháp lý như bản giấy."),
    ("DVC-NN-03", "An ninh mạng & Tội phạm công nghệ cao", "Hướng dẫn trình báo lừa đảo chiếm đoạt tài sản qua không gian mạng", "Công an Xã / Phòng An ninh mạng",
     "Sao kê chuyển khoản ngân hàng, ảnh chụp màn hình tin nhắn, số điện thoại/tài khoản ngân hàng đối tượng, đường link giả mạo.",
     "Tiếp nhận ngay khi công dân trình báo", "Miễn phí", "Trực tiếp tại Công an xã nơi cư trú hoặc Cổng cảnh báo",
     "Luật An ninh mạng 2018; Bộ luật TTHS",
     "1. Chụp lưu toàn bộ bằng chứng giao dịch -> 2. Khóa khẩn cấp tài khoản ngân hàng -> 3. Đến Công an xã lập biên bản trình báo.",
     "Cảnh giác tuyệt đối thủ đoạn giả danh Công an gọi video yêu cầu cài app DVC giả."),
    ("DVC-HT-03", "Hộ tịch liên thông Đề án 06", "Đăng ký kết hôn và cấp Giấy xác nhận tình trạng hôn nhân tại UBND xã", "UBND Xã Tân Tiến",
     "Tờ khai đăng ký kết hôn/xác nhận tình trạng hôn nhân; CCCD/VNeID Mức 2 của hai bên.",
     "Giải quyết trong ngày (kết hôn) / 03 ngày làm việc (xác nhận độc thân)", "Miễn phí (công dân trong nước)", "Toàn trình / Một phần trên Cổng DVC Quốc gia",
     "Luật Hộ tịch 2014; Nghị định 123/2015/NĐ-CP",
     "1. Nộp tờ khai trực tuyến trên dichvucong.gov.vn hoặc tại UBND xã -> 2. Tra cứu liên thông tình trạng hôn nhân -> 3. Ký sổ và nhận Giấy chứng nhận kết hôn.",
     "Nam từ đủ 20 tuổi, nữ từ đủ 18 tuổi mới đủ điều kiện kết hôn."),
    ("DVC-HC-01", "Người nước ngoài & Lý lịch tư pháp", "Cấp Hộ chiếu phổ thông gắn chip điện tử trực tuyến toàn trình", "Phòng Quản lý Xuất nhập cảnh / Cục QLXNC",
     "CCCD gắn chip còn hạn; Tài khoản VNeID Mức 2; Ảnh chân dung 4x6 nền trắng tải lên hệ thống.",
     "08 ngày làm việc (05 ngày tại Cục QLXNC)", "160.000đ (nộp trực tuyến) / 200.000đ (trực tiếp)", "Toàn trình qua Cổng DVC Bộ Công an",
     "Luật Xuất cảnh, nhập cảnh của công dân Việt Nam",
     "1. Đăng nhập dichvucong.bocongan.gov.vn bằng VNeID -> 2. Tải ảnh 4x6 & điền tờ khai -> 3. Thanh toán lệ phí online -> 4. Nhận hộ chiếu qua bưu điện hoặc trực tiếp.",
     "Không cần đến trực tiếp cơ quan Công an nếu nộp hồ sơ toàn trình hợp lệ."),
    ("DVC-BH-01", "Hộ tịch liên thông Đề án 06", "Cấp lại, gia hạn thẻ Bảo hiểm y tế (BHYT) và tích hợp lên VNeID", "BHXH / Cổng Dịch vụ công Quốc gia",
     "Số định danh cá nhân (CCCD); Tài khoản VNeID Mức 2 hoặc VssID.",
     "Giải quyết ngay / 03 ngày làm việc", "Miễn phí cấp lại / Đóng phí gia hạn theo hộ gia đình", "Toàn trình qua DVC Quốc gia & VNeID",
     "Luật BHYT; Đề án 06/CP",
     "1. Mở VNeID -> Ví giấy tờ -> Tích hợp thẻ BHYT -> 2. Hoặc gia hạn thẻ BHYT trực tuyến trên dichvucong.gov.vn.",
     "Thẻ BHYT điện tử trên VNeID có giá trị sử dụng khi đi khám chữa bệnh.")
]

# ==============================================================================
# DỮ LIỆU MẪU: 25 HỒ SƠ DỊCH VỤ CÔNG (CHỨA PII ĐỂ KIỂM CHỨNG RBAC & DLP)
# ==============================================================================
SEED_PUBLIC_SERVICE_APPLICATIONS = [
    ("DVC-TT-2026-001", "Quản lý cư trú", "Đăng ký thường trú", "Vũ Minh Quân", "031205009101", "0987654321", "2026-11-20", "2026-11-29", "Đã hoàn thành", "Thượng úy Trần Minh Đức", "Đã cập nhật CSDL dân cư"),
    ("DVC-TT-2026-002", "Quản lý cư trú", "Đăng ký tạm trú", "Lò Thị Thương", "014201004321", "0978901235", "2026-12-01", "2026-12-04", "Đang xử lý", "Thượng úy Trần Minh Đức", "Chờ CSKV xác minh nhà trọ số 5"),
    ("DVC-TT-2026-003", "Đăng ký xe cấp xã", "Đăng ký xe mô tô lần đầu", "Nguyễn Văn Nam", "031098001111", "0978901234", "2026-12-02", "2026-12-04", "Đã hoàn thành", "Đại úy Lê Thị Mai", "Biển số 15B4-128.45"),
    ("DVC-TT-2026-004", "Căn cước & VNeID", "Kích hoạt VNeID Mức 2", "Trần Thị Thảo", "031203001122", "0934567892", "2026-12-03", "2026-12-05", "Đã hoàn thành", "Đại úy Lê Thị Mai", "Kích hoạt thành công trên thiết bị mới"),
    ("DVC-TT-2026-005", "Quản lý cư trú", "Cấp Giấy xác nhận CT07", "Hoàng Hải Yến", "031200002233", "0945678903", "2026-12-04", "2026-12-05", "Đã hoàn thành", "Đại úy Lê Thị Mai", "Trả kết quả điện tử qua DVC"),
    ("DVC-TT-2026-006", "PCCC & CNCH", "Kiểm tra điều kiện PCCC nhà trọ", "Nguyễn Văn Nam", "031098001111", "0978901234", "2026-12-05", "2026-12-12", "Chờ kiểm tra thực địa", "Thiếu tá Nguyễn Văn An", "Cơ sở nhà trọ 12 phòng Xóm Chợ"),
    ("DVC-TT-2026-007", "Đăng ký xe cấp xã", "Sang tên xe gắn máy", "Lê Văn Tuấn", "038202005432", "0978901236", "2026-12-05", "2026-12-09", "Đang xử lý", "Đại úy Lê Thị Mai", "Đã nộp chứng từ thu hồi biển cũ"),
    ("DVC-TT-2026-008", "Hộ tịch liên thông Đề án 06", "Liên thông Khai sinh - Thường trú - BHYT", "Ngô Diệp Chi", "031216001236", "0989012345", "2026-11-28", "2026-12-05", "Đã hoàn thành", "Đại úy Lê Thị Mai", "Đã cấp mã định danh cá nhân"),
    ("DVC-TT-2026-009", "Quản lý cư trú", "Tách hộ gia đình", "Đặng Văn Cường", "031092006790", "0967890125", "2026-12-06", "2026-12-13", "Chờ bổ sung hồ sơ", "Thượng úy Trần Minh Đức", "Thiếu văn bản đồng ý của chủ hộ"),
    ("DVC-TT-2026-010", "Quản lý cư trú", "Khai báo tạm vắng", "Lưu Văn Chiến", "031201005546", "0985566773", "2026-11-15", "2026-11-16", "Đã hoàn thành", "Thượng úy Trần Minh Đức", "Đi thực hiện nghĩa vụ quân sự"),
    ("DVC-TT-2026-011", "ANTT & Ngành nghề có điều kiện", "Cấp GCN đủ điều kiện ANTT", "Đoàn Văn Vượng", "031078009911", "0918765432", "2026-12-01", "2026-12-08", "Đang xử lý", "Thiếu tá Nguyễn Văn An", "Cửa hàng kinh doanh khí gas hóa lỏng"),
    ("DVC-TT-2026-012", "Đăng ký xe cấp xã", "Cấp lại chứng nhận đăng ký xe", "Phạm Văn Nam", "031096008897", "0901234569", "2026-12-06", "2026-12-10", "Đang xử lý", "Đại úy Lê Thị Mai", "Bị mất giấy đăng ký xe máy"),
    ("DVC-TT-2026-013", "Căn cước & VNeID", "Cấp thẻ Căn cước dưới 14 tuổi", "Lê Gia Bảo", "031215005680", "0956789013", "2026-12-02", "2026-12-11", "Đã hoàn thành", "Đại úy Lê Thị Mai", "Đã thu sinh trắc mống mắt tại xã"),
    ("DVC-TT-2026-014", "Quản lý cư trú", "Đăng ký tạm trú", "Bùi Thị Mến", "037200006543", "0978901237", "2026-12-07", "2026-12-10", "Đang xử lý", "Thượng úy Trần Minh Đức", "Công nhân KCN Tràng Duệ"),
    ("DVC-TT-2026-015", "Người nước ngoài & Lý lịch tư pháp", "Khai báo tạm trú người nước ngoài", "Trần Đình Trọng", "036201008811", "0952233441", "2026-12-08", "2026-12-08", "Đã hoàn thành", "Thiếu tá Nguyễn Văn An", "Khai báo cho chuyên gia kỹ thuật lưu trú 5 ngày"),
    ("DVC-TT-2026-016", "Giao thông & Phạt nguội", "Xác nhận hoàn thành nộp phạt nguội", "Nguyễn Quang Huy", "031098001190", "0963344553", "2026-12-07", "2026-12-08", "Đã hoàn thành", "Đại úy Lê Thị Mai", "Nộp phạt trực tuyến Cổng DVCQG"),
    ("DVC-TT-2026-017", "Vũ khí & Pháo hoa", "Tiếp nhận giao nộp công cụ hỗ trợ", "Bùi Hữu Trí", "031065007789", "0923456780", "2026-11-29", "2026-11-29", "Đã hoàn thành", "Thiếu tá Nguyễn Văn An", "Tự giác giao nộp súng hơi tự chế"),
    ("DVC-TT-2026-018", "PCCC & CNCH", "Tập huấn PCCC tổ liên gia", "Phạm Quốc Toản", "031070008899", "0901234567", "2026-12-04", "2026-12-06", "Đã hoàn thành", "Thiếu tá Nguyễn Văn An", "Đã cấp chứng nhận tập huấn Thôn 3"),
    ("DVC-TT-2026-019", "Quản lý cư trú", "Đăng ký tạm trú", "Hà Thị Mười", "012202009944", "0937788991", "2026-12-07", "2026-12-10", "Đang xử lý", "Thượng úy Trần Minh Đức", "Nhà trọ Bác Tám Thôn 2"),
    ("DVC-TT-2026-020", "Căn cước & VNeID", "Khóa tạm thời VNeID do mất máy", "Vũ Văn Thành", "031080001234", "0912345678", "2026-12-08", "2026-12-08", "Đã hoàn thành", "Đại úy Lê Thị Mai", "Đã xác minh CCCD và mở khóa trên máy mới")
]

# ==============================================================================
# DỮ LIỆU MẪU: 18 XE ĐĂNG KÝ TẠI CÔNG AN XÃ (commune_vehicles)
# ==============================================================================
SEED_COMMUNE_VEHICLES = [
    ("15B4-102.35", "Vũ Văn Thành", "031080001234", "0912345678", "Honda Wave Alpha", "Xe mô tô", "2024-03-15", "Thôn 1", "Đang lưu hành"),
    ("15B4-118.90", "Nguyễn Thị Hoa", "031182005678", "0912345679", "Honda Vision", "Xe mô tô", "2024-06-10", "Thôn 1", "Đang lưu hành"),
    ("15B4-128.45", "Nguyễn Văn Nam", "031098001111", "0978901234", "Yamaha Sirius", "Xe mô tô", "2026-12-04", "Xóm Chợ", "Đang lưu hành"),
    ("15B4-204.11", "Trần Văn Hùng", "031075003456", "0934567890", "Honda Future 125", "Xe mô tô", "2023-11-20", "Thôn 1", "Đang lưu hành"),
    ("15B4-219.66", "Hoàng Văn Dũng", "031068004567", "0945678901", "Honda Air Blade", "Xe mô tô", "2024-01-12", "Thôn 2", "Đang lưu hành"),
    ("15B4-233.09", "Trịnh Thu Hà", "031190005679", "0956789013", "Honda Lead", "Xe mô tô", "2024-08-19", "Thôn 2", "Đang lưu hành"),
    ("15B4-301.77", "Đặng Văn Cường", "031092006790", "0967890125", "Yamaha Exciter 155", "Xe mô tô", "2025-02-14", "Thôn 3", "Đang lưu hành"),
    ("15B4-315.42", "Ngô Minh Tuấn", "031085007890", "0989012345", "Honda SH Mode", "Xe mô tô", "2025-05-03", "Thôn 4", "Đang lưu hành"),
    ("15B4-340.88", "Phạm Văn Nam", "031096008897", "0901234569", "Honda Winner X", "Xe mô tô", "2024-09-22", "Thôn 3", "Đang xin cấp lại giấy ĐK"),
    ("15AA-045.12", "Vũ Phương Linh", "031208009102", "0987654322", "VinFast Evo 200", "Xe máy điện", "2025-09-01", "Thôn 1", "Đang lưu hành"),
    ("15AA-062.19", "Tô Hải Nam", "031207006635", "0916677883", "Yadea G5", "Xe máy điện", "2025-08-25", "Thôn 3", "Đang lưu hành"),
    ("15B4-409.51", "Phan Văn Hậu", "031084007722", "0974455661", "Honda Dream", "Xe mô tô", "2023-09-18", "Thôn 2", "Đang lưu hành"),
    ("15B4-422.07", "Lê Hoàng Long", "031086004455", "0941122335", "Yamaha Janus", "Xe mô tô", "2024-12-01", "Thôn 3", "Đang lưu hành"),
    ("15B4-455.33", "Nguyễn Quang Huy", "031098001190", "0963344553", "Honda Vario 160", "Xe mô tô", "2025-04-10", "Thôn 4", "Đang lưu hành"),
    ("15B4-480.14", "Lê Văn Tuấn", "038202005432", "0978901236", "Honda Blade 110", "Xe mô tô", "2026-12-05", "Xóm Chợ", "Chờ sang tên")
]

# ==============================================================================
# DỮ LIỆU MẪU: 14 CƠ SỞ PCCC & NGÀNH NGHỀ CÓ ĐIỀU KIỆN (pccc_facilities)
# ==============================================================================
SEED_PCCC_FACILITIES = [
    ("PCCC-TT-001", "Nhà trọ số 5 Xóm Chợ (12 phòng)", "Nhà trọ cho thuê", "Xóm Chợ", "Nguyễn Văn Nam", "0978901234", "2026-11-15", "Đạt yêu cầu", "Đã trang bị 04 bình MFZ4, có lối thoát nạn thứ 2"),
    ("PCCC-TT-002", "Nhà trọ Chị Liên (18 phòng)", "Nhà trọ cho thuê", "Xóm Chợ", "Trần Thị Liên", "0952233440", "2026-11-18", "Đạt yêu cầu", "Có hệ thống báo cháy liên kết và aptomat chống giật"),
    ("PCCC-TT-003", "Nhà trọ Bác Tám (10 phòng)", "Nhà trọ cho thuê", "Thôn 2", "Hà Thị Mười", "0937788991", "2026-11-20", "Cần bổ sung", "Cần lắp thêm đèn chiếu sáng sự cố tại cầu thang"),
    ("PCCC-TT-004", "Cửa hàng Gas & Bếp Minh Vượng", "Kinh doanh khí dầu mỏ hóa lỏng", "Thôn 2", "Đoàn Văn Vượng", "0918765432", "2026-11-10", "Đạt yêu cầu", "Kho chứa tách biệt khu sinh hoạt, có GCN ANTT"),
    ("PCCC-TT-005", "Xưởng mộc mỹ nghệ Vượng Phát", "Sản xuất chế biến gỗ", "Thôn 2", "Đoàn Văn Vượng", "0918765432", "2026-11-12", "Cần giám sát", "Vật liệu dễ cháy cao, nhắc nhở vệ sinh bụi gỗ hàng ngày"),
    ("PCCC-TT-006", "Bãi vật liệu xây dựng Quang Hải", "Kho bãi vật liệu", "Thôn 4", "Nguyễn Quang Hải", "0963344551", "2026-10-28", "Đạt yêu cầu", "Trang bị đầy đủ họng nước và bình chữa cháy CO2"),
    ("PCCC-TT-007", "Tiệm sửa xe & phụ tùng Phan Hậu", "Hộ kinh doanh kết hợp nhà ở", "Thôn 2", "Phan Văn Hậu", "0974455661", "2026-11-25", "Đạt yêu cầu", "Không để xăng dầu gần nguồn lửa"),
    ("PCCC-TT-008", "Nhà nghỉ Bình Minh Xã Tân Tiến", "Cơ sở lưu trú có điều kiện ANTT", "Thôn 1", "Phạm Thị Lan", "0934567891", "2026-11-05", "Đạt yêu cầu", "Khai báo lưu trú 100% qua phần mềm ASM"),
    ("PCCC-TT-009", "Cơ sở Karaoke Sóng Xanh", "Dịch vụ giải trí có điều kiện", "Thôn 3", "Tô Văn Bính", "0916677881", "2026-10-15", "Tạm đình chỉ", "Đang cải tạo lối thoát nạn chuẩn QCVN 06:2022/BXD"),
    ("PCCC-TT-010", "Quầy thuốc Tây Kim Oanh", "Hộ kinh doanh y tế", "Thôn 3", "Phan Kim Oanh", "0941122336", "2026-11-22", "Đạt yêu cầu", "Có bình chữa cháy CO2 bảo vệ thiết bị điện"),
    ("PCCC-TT-011", "Tổ liên gia An toàn PCCC Số 1", "Mô hình cộng đồng", "Thôn 1", "Trần Văn Hùng", "0934567890", "2026-12-01", "Đạt yêu cầu", "10 hộ liên kết chuông báo cháy và kẻng báo động"),
    ("PCCC-TT-012", "Tổ liên gia An toàn PCCC Số 2", "Mô hình cộng đồng", "Thôn 3", "Phạm Quốc Toản", "0901234567", "2026-12-04", "Đạt yêu cầu", "Đã thực hành diễn tập PCCC tháng 12/2026")
]


# ==============================================================================
# DỮ LIỆU MẪU NHÂN KHẨU (63 BẢN GHI) & KHO TRI THỨC ĐA LĨNH VỰC
# ==============================================================================
SEED_COMMUNE_RESIDENTS = [
    ("031080001234", "Vũ Văn Thành", "1980-05-12", "Nam", "HK-TT-001", True, "Chủ hộ", "Thôn 1", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 12 Thôn 1, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0912345678", "Chủ hộ gia đình văn hóa"),
    ("031182005678", "Nguyễn Thị Hoa", "1982-08-20", "Nữ", "HK-TT-001", False, "Vợ", "Thôn 1", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 12 Thôn 1, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0912345679", "Hội viên Phụ nữ thôn 1"),
    ("031205009101", "Vũ Minh Quân", "2005-11-03", "Nam", "HK-TT-001", False, "Con đẻ", "Thôn 1", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 12 Thôn 1, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0987654321", "Sinh viên đại học, đã đăng ký nghĩa vụ quân sự cấp xã"),
    ("031208009102", "Vũ Phương Linh", "2008-04-15", "Nữ", "HK-TT-001", False, "Con đẻ", "Thôn 1", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 12 Thôn 1, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0987654322", "Học sinh Trường THPT An Dương"),
    ("031050009103", "Vũ Văn Căn", "1950-01-08", "Nam", "HK-TT-001", False, "Bố đẻ", "Thôn 1", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 12 Thôn 1, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0987654323", "Hội Người cao tuổi Thôn 1, nhận lương hưu tại xã"),
    ("031075003456", "Trần Văn Hùng", "1975-03-15", "Nam", "HK-TT-002", True, "Chủ hộ", "Thôn 1", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 45 Thôn 1, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0934567890", "Trưởng xóm Đông Thôn 1"),
    ("031178007890", "Phạm Thị Lan", "1978-09-25", "Nữ", "HK-TT-002", False, "Vợ", "Thôn 1", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 45 Thôn 1, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0934567891", "Chủ cơ sở lưu trú Bình Minh"),
    ("031203001122", "Trần Thị Thảo", "2003-01-18", "Nữ", "HK-TT-002", False, "Con đẻ", "Thôn 1", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 45 Thôn 1, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0934567892", "Đang tạm trú học tập tại Hà Nội"),
    ("031206001123", "Trần Văn Khang", "2006-07-22", "Nam", "HK-TT-002", False, "Con đẻ", "Thôn 1", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 45 Thôn 1, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0934567893", "Đã cấp thẻ Căn cước mới tại xã"),
    ("031068004567", "Hoàng Văn Dũng", "1968-07-09", "Nam", "HK-TT-003", True, "Chủ hộ", "Thôn 2", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 88 Thôn 2, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0945678901", "Bí thư chi bộ Thôn 2"),
    ("031172008901", "Đỗ Thị Oanh", "1972-12-14", "Nữ", "HK-TT-003", False, "Vợ", "Thôn 2", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 88 Thôn 2, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0945678902", "Giáo viên trường Tiểu học Tân Tiến"),
    ("031200002233", "Hoàng Hải Yến", "2000-03-30", "Nữ", "HK-TT-003", False, "Con đẻ", "Thôn 2", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 88 Thôn 2, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0945678903", "Cán bộ hợp đồng Văn phòng UBND Xã Tân Tiến"),
    ("031088005678", "Lê Đức Thắng", "1988-04-22", "Nam", "HK-TT-004", True, "Chủ hộ", "Thôn 2", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 102 Thôn 2, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Tạm vắng", "0956789012", "Lái xe container cảng Đình Vũ, tạm vắng dài ngày"),
    ("031190005679", "Trịnh Thu Hà", "1990-09-11", "Nữ", "HK-TT-004", False, "Vợ", "Thôn 2", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 102 Thôn 2, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0956789013", "Kế toán tại Cụm công nghiệp An Hưng"),
    ("031215005680", "Lê Gia Bảo", "2015-06-01", "Nam", "HK-TT-004", False, "Con đẻ", "Thôn 2", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 102 Thôn 2, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "", "Học sinh Tiểu học, đã cấp Căn cước dưới 14 tuổi"),
    ("031062006789", "Đặng Văn Bình", "1962-02-05", "Nam", "HK-TT-005", True, "Chủ hộ", "Thôn 3", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 15 Thôn 3, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0967890123", "Thương binh 4/4, Hội Cựu chiến binh xã Tân Tiến"),
    ("031165009012", "Bùi Thị Tuyết", "1965-06-30", "Nữ", "HK-TT-005", False, "Vợ", "Thôn 3", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 15 Thôn 3, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0967890124", "Cán bộ hưu trí xã, Hội Người cao tuổi"),
    ("031092006790", "Đặng Văn Cường", "1992-11-19", "Nam", "HK-TT-005", False, "Con đẻ", "Thôn 3", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 15 Thôn 3, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0967890125", "Đảng viên trẻ, công tác tại Ban Chỉ huy Quân sự xã"),
    ("031098001111", "Nguyễn Văn Nam", "1998-10-10", "Nam", "HK-TT-006", True, "Chủ hộ trọ", "Xóm Chợ", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Nhà trọ số 5 Xóm Chợ, Thôn 1, Xã Tân Tiến", "Tạm trú", "0978901234", "Công nhân Khu công nghiệp Tràng Duệ"),
    ("014201004321", "Lò Thị Thương", "2001-08-16", "Nữ", "HK-TT-006", False, "Người thuê trọ", "Xóm Chợ", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Nhà trọ số 5 Xóm Chợ, Thôn 1, Xã Tân Tiến", "Tạm trú", "0978901235", "Quê quán Quỳnh Nhai, Sơn La; đăng ký tạm trú 12 tháng, công nhân may"),
    ("038202005432", "Lê Văn Tuấn", "2002-04-12", "Nam", "HK-TT-006", False, "Người thuê trọ", "Xóm Chợ", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Nhà trọ số 5 Xóm Chợ, Thôn 1, Xã Tân Tiến", "Tạm trú", "0978901236", "Quê quán Hoằng Hóa, Thanh Hóa; thợ điện KCN"),
    ("037200006543", "Bùi Thị Mến", "2000-12-05", "Nữ", "HK-TT-006", False, "Người thuê trọ", "Xóm Chợ", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Nhà trọ số 5 Xóm Chợ, Thôn 1, Xã Tân Tiến", "Tạm trú", "0978901237", "Quê quán Nho Quan, Ninh Bình; công nhân linh kiện điện tử"),
    ("031085007890", "Ngô Minh Tuấn", "1985-01-29", "Nam", "HK-TT-007", True, "Chủ hộ", "Thôn 4", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 204 Thôn 4, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0989012345", "Kỹ sư cơ khí KCN An Dương"),
    ("031187001234", "Đinh Thị Hương", "1987-10-04", "Nữ", "HK-TT-007", False, "Vợ", "Thôn 4", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 204 Thôn 4, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0989012346", "Bác sĩ Trạm Y tế Xã Tân Tiến"),
    ("031212001235", "Ngô Minh Khôi", "2012-05-18", "Nam", "HK-TT-007", False, "Con đẻ", "Thôn 4", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 204 Thôn 4, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "", "Học sinh THCS Tân Tiến"),
    ("031216001236", "Ngô Diệp Chi", "2016-09-02", "Nữ", "HK-TT-007", False, "Con đẻ", "Thôn 4", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 204 Thôn 4, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "", "Học sinh Tiểu học Tân Tiến"),
    ("031070008899", "Phạm Quốc Toản", "1970-08-14", "Nam", "HK-TT-008", True, "Chủ hộ", "Thôn 3", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 32 Thôn 3, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0901234567", "Chủ nhiệm HTX Rau an toàn Tân Tiến"),
    ("031174008898", "Lê Thị Thắm", "1974-03-21", "Nữ", "HK-TT-008", False, "Vợ", "Thôn 3", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 32 Thôn 3, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0901234568", "Hội viên Nông dân Thôn 3"),
    ("031096008897", "Phạm Văn Nam", "1996-12-09", "Nam", "HK-TT-008", False, "Con đẻ", "Thôn 3", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 32 Thôn 3, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0901234569", "Lái xe tải vận chuyển nông sản"),
    ("031078009911", "Đoàn Văn Vượng", "1978-02-17", "Nam", "HK-TT-009", True, "Chủ hộ", "Thôn 2", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 71 Thôn 2, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0918765432", "Chủ xưởng mộc & cửa hàng gas Thôn 2"),
    ("031180009912", "Nguyễn Thị Sen", "1980-07-29", "Nữ", "HK-TT-009", False, "Vợ", "Thôn 2", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 71 Thôn 2, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0918765433", "Thợ phụ gia công đồ gỗ"),
    ("031204009913", "Đoàn Văn Thịnh", "2004-10-08", "Nam", "HK-TT-009", False, "Con đẻ", "Thôn 2", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 71 Thôn 2, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0918765434", "Thanh niên trong độ tuổi nhập ngũ đợt 2026"),
    ("031202007788", "Bùi Hữu Phước", "2002-09-14", "Nam", "HK-TT-010", True, "Chủ hộ", "Thôn 4", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 115 Thôn 4, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0923456789", "Đã khám sơ tuyển nghĩa vụ quân sự đợt 1 năm 2026"),
    ("031065007789", "Bùi Hữu Trí", "1965-04-03", "Nam", "HK-TT-010", False, "Bố đẻ", "Thôn 4", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 115 Thôn 4, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0923456780", "Ngư dân đánh bắt thủy sản ven sông"),
    ("031168007790", "Vũ Thị Nguyệt", "1968-11-12", "Nữ", "HK-TT-010", False, "Mẹ đẻ", "Thôn 4", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 115 Thôn 4, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0923456781", "Làm nông nghiệp tại thôn"),
    ("031045003322", "Dương Thị Lụa", "1945-06-20", "Nữ", "HK-TT-011", True, "Chủ hộ", "Thôn 1", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 04 Thôn 1, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0931122334", "Hộ người cao tuổi neo đơn, hưởng trợ cấp xã hội cấp xã"),
    ("031086004455", "Lê Hoàng Long", "1986-08-05", "Nam", "HK-TT-012", True, "Chủ hộ", "Thôn 3", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 66 Thôn 3, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0941122335", "Nhân viên kỹ thuật điện lực huyện An Dương"),
    ("031188004456", "Phan Kim Oanh", "1988-01-14", "Nữ", "HK-TT-012", False, "Vợ", "Thôn 3", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 66 Thôn 3, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0941122336", "Dược sĩ hiệu thuốc tư nhân thôn 3"),
    ("031214004457", "Lê Hoàng Yến", "2014-11-23", "Nữ", "HK-TT-012", False, "Con đẻ", "Thôn 3", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 66 Thôn 3, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "", "Học sinh Tiểu học Tân Tiến"),
    ("036201008811", "Trần Đình Trọng", "2001-05-19", "Nam", "HK-TT-013", True, "Chủ hộ trọ", "Xóm Chợ", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Phòng 102 Nhà trọ Chị Liên, Thôn 1, Xã Tân Tiến", "Tạm trú", "0952233441", "Quê quán Nam Trực, Nam Định; thợ hàn xưởng cơ khí"),
    ("036203008812", "Trần Đình Thành", "2003-09-02", "Nam", "HK-TT-013", False, "Em trai", "Xóm Chợ", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Phòng 102 Nhà trọ Chị Liên, Thôn 1, Xã Tân Tiến", "Tạm trú", "0952233442", "Quê quán Nam Định; phụ kho KCN Tràng Duệ"),
    ("027200008813", "Hồ Văn Cường", "2000-02-14", "Nam", "HK-TT-013", False, "Bạn cùng phòng", "Xóm Chợ", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Phòng 102 Nhà trọ Chị Liên, Thôn 1, Xã Tân Tiến", "Tạm trú", "0952233443", "Quê quán Bắc Kạn; công nhân lắp ráp bo mạch"),
    ("026202008814", "Vi Thị Hoa", "2002-11-28", "Nữ", "HK-TT-013", False, "Người thuê trọ", "Xóm Chợ", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Phòng 103 Nhà trọ Chị Liên, Thôn 1, Xã Tân Tiến", "Tạm trú", "0952233444", "Quê quán Chi Lăng, Lạng Sơn; công nhân may bao bì"),
    ("031072001188", "Nguyễn Quang Hải", "1972-10-15", "Nam", "HK-TT-014", True, "Chủ hộ", "Thôn 4", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 238 Thôn 4, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0963344551", "Chủ bến bãi vật liệu xây dựng xã Tân Tiến"),
    ("031175001189", "Đặng Thị Loan", "1975-04-08", "Nữ", "HK-TT-014", False, "Vợ", "Thôn 4", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 238 Thôn 4, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0963344552", "Quản lý hóa đơn chứng từ bãi cát đá"),
    ("031098001190", "Nguyễn Quang Huy", "1998-07-25", "Nam", "HK-TT-014", False, "Con đẻ", "Thôn 4", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 238 Thôn 4, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0963344553", "Lái xe tải ben tự đổ 15 tấn"),
    ("031084007722", "Phan Văn Hậu", "1984-03-11", "Nam", "HK-TT-015", True, "Chủ hộ", "Thôn 2", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 52 Thôn 2, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0974455661", "Thợ sửa xe máy ngã ba Thôn 2"),
    ("031186007723", "Vũ Thị Thắm", "1986-12-04", "Nữ", "HK-TT-015", False, "Vợ", "Thôn 2", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 52 Thôn 2, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0974455662", "Bán hàng tạp hóa tại nhà"),
    ("031209007724", "Phan Tiến Đạt", "2009-08-16", "Nam", "HK-TT-015", False, "Con đẻ", "Thôn 2", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 52 Thôn 2, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "", "Học sinh Trường THCS Tân Tiến"),
    ("031076005544", "Lưu Văn Cảnh", "1976-06-19", "Nam", "HK-TT-016", True, "Chủ hộ", "Thôn 1", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 19 Thôn 1, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0985566771", "Làm đậu phụ truyền thống cung cấp cho chợ xã"),
    ("031179005545", "Mai Thị Liễu", "1979-09-07", "Nữ", "HK-TT-016", False, "Vợ", "Thôn 1", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 19 Thôn 1, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0985566772", "Kinh doanh thực phẩm tại chợ Tân Tiến"),
    ("031201005546", "Lưu Văn Chiến", "2001-01-30", "Nam", "HK-TT-016", False, "Con đẻ", "Thôn 1", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 19 Thôn 1, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Tạm vắng", "0985566773", "Đang thực hiện nghĩa vụ quân sự tại Quân khu 3"),
    ("031081006633", "Tô Văn Bính", "1981-11-24", "Nam", "HK-TT-017", True, "Chủ hộ", "Thôn 3", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 94 Thôn 3, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0916677881", "Lái xe taxi gia đình đưa đón công nhân"),
    ("031183006634", "Nguyễn Thị Lành", "1983-05-18", "Nữ", "HK-TT-017", False, "Vợ", "Thôn 3", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 94 Thôn 3, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0916677882", "Thợ may công nghiệp tại nhà"),
    ("031207006635", "Tô Hải Nam", "2007-02-10", "Nam", "HK-TT-017", False, "Con đẻ", "Thôn 3", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 94 Thôn 3, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0916677883", "Học sinh THPT An Dương"),
    ("012202009944", "Hà Thị Mười", "2002-07-07", "Nữ", "HK-TT-018", True, "Chủ hộ trọ", "Thôn 2", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Nhà trọ Bác Tám, Thôn 2, Xã Tân Tiến", "Tạm trú", "0937788991", "Quê Mường Lò, Yên Bái; công nhân đóng gói linh kiện"),
    ("015201009945", "Tòng Thị Phương", "2001-03-15", "Nữ", "HK-TT-018", False, "Người thuê trọ", "Thôn 2", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Nhà trọ Bác Tám, Thôn 2, Xã Tân Tiến", "Tạm trú", "0937788992", "Quê Thuận Châu, Sơn La; công nhân kiểm thử bo mạch"),
    ("014203009946", "Cà Văn Thắng", "2003-10-21", "Nam", "HK-TT-018", False, "Người thuê trọ", "Thôn 2", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Nhà trọ Bác Tám, Thôn 2, Xã Tân Tiến", "Tạm trú", "0937788993", "Quê Mai Sơn, Sơn La; bảo vệ kho KCN An Dương"),
    ("031054002211", "Đào Văn Bách", "1954-12-08", "Nam", "HK-TT-019", True, "Chủ hộ", "Thôn 4", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 168 Thôn 4, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0948899001", "Cán bộ Hưu trí Hải quân, Chi hội trưởng Khuyến học thôn 4"),
    ("031158002212", "Trần Thị Ánh", "1958-04-16", "Nữ", "HK-TT-019", False, "Vợ", "Thôn 4", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 168 Thôn 4, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0948899002", "Nguyên giáo viên Trường THCS Tân Tiến"),
    ("031089001155", "Nguyễn Văn Hùng", "1989-08-22", "Nam", "HK-TT-020", True, "Chủ hộ", "Thôn 1", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 08 Thôn 1, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0959900111", "Cán bộ Đội Cảnh sát trật tự Công an huyện An Dương"),
    ("031192001156", "Vũ Kiều Trang", "1992-02-14", "Nữ", "HK-TT-020", False, "Vợ", "Thôn 1", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 08 Thôn 1, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "0959900112", "Cán bộ Thuế Chi cục Thuế khu vực An Dương"),
    ("031218001157", "Nguyễn Minh Châu", "2018-10-09", "Nữ", "HK-TT-020", False, "Con đẻ", "Thôn 1", "Xã Tân Tiến", "Huyện An Dương", "TP. Hải Phòng", "Số 08 Thôn 1, Xã Tân Tiến, Huyện An Dương, Hải Phòng", "Thường trú", "", "Học sinh Lớp 1 Trường Tiểu học Tân Tiến")
]

SEED_COMMUNE_KNOWLEDGE = [
    ("Quản lý cư trú", "Thủ tục đăng ký thường trú tại Công an Xã", "Quy trình giải quyết hồ sơ thường trú Công an Xã Tân Tiến",
     "thường trú, nhập khẩu, ct01, công an xã tân tiến, cư trú",
     "Công dân nộp hồ sơ trực tiếp tại Bộ phận Tiếp nhận và Trả kết quả Công an Xã Tân Tiến hoặc qua Cổng Dịch vụ công Quốc gia/VNeID. Hồ sơ gồm: Tờ khai thay đổi thông tin cư trú (Mẫu CT01); Giấy tờ chứng minh chỗ ở hợp pháp (Sổ đỏ, Hợp đồng mua bán nhà, Hợp đồng tặng cho hoặc văn bản đồng ý của chủ hộ). Thời hạn giải quyết: 07 ngày làm việc.",
     "https://dichvucong.gov.vn/thu-tuc-thuong-tru-cap-xa"),
    ("Quản lý cư trú", "Thủ tục đăng ký tạm trú cho công nhân, người lao động thuê trọ", "Quy trình quản lý nhân khẩu tạm trú Công an Xã Tân Tiến",
     "tạm trú, thuê trọ, công nhân kcn, tràng duệ, asm, lưu trú",
     "Công dân sinh sống tại chỗ ở hợp pháp ngoài phạm vi đơn vị hành chính cấp xã nơi đã đăng ký thường trú từ 30 ngày trở lên phải đăng ký tạm trú tại Công an xã. Hồ sơ gồm: Tờ khai CT01 và hợp đồng thuê trọ hoặc cam kết bảo lãnh của chủ nhà trọ. Thời hạn giải quyết: 03 ngày làm việc; thời hạn tạm trú tối đa 02 năm/lần.",
     "https://dichvucong.bocongan.gov.vn/thu-tuc-tam-tru-xa"),
    ("Quản lý cư trú", "Thủ tục tách hộ gia đình trong cùng chỗ ở hợp pháp", "Điều 25 Luật Cư trú 2020 tại Công an Xã",
     "tách hộ, chủ hộ, ct01, cư trú",
     "Thành viên hộ gia đình có năng lực hành vi dân sự đầy đủ, được chủ hộ và các thành viên khác đồng ý bằng văn bản được phép tách hộ trong cùng chỗ ở hợp pháp. Nộp Tờ khai CT01 kèm văn bản đồng ý của chủ hộ. Thời hạn giải quyết: 05 ngày làm việc.",
     "https://dichvucong.bocongan.gov.vn/tach-ho-khau-cap-xa"),
    ("Xác nhận cư trú", "Thủ tục cấp Giấy xác nhận thông tin về cư trú (Mẫu CT07)", "Thông tư 55/2021/TT-BCA & Thông tư 66/2023/TT-BCA",
     "ct07, xác nhận cư trú, thông tin cư trú",
     "Công dân gửi yêu cầu qua Cổng DVC Quốc gia, VNeID hoặc trực tiếp tại Công an xã để xin cấp Giấy xác nhận thông tin về cư trú (CT07). Thời hạn giải quyết: 01 ngày làm việc (03 ngày nếu cần xác minh). Giấy xác nhận CT07 có giá trị sử dụng 01 năm kể từ ngày cấp, miễn lệ phí.",
     "https://dichvucong.bocongan.gov.vn/xac-nhan-cu-tru-ct07"),
    ("Quản lý cư trú", "Thủ tục khai báo tạm vắng và thông báo lưu trú qua ASM/VNeID", "Điều 30, 31 Luật Cư trú 2020",
     "tạm vắng, lưu trú, asm, vneid, chủ nhà trọ, 23h",
     "Chủ nhà trọ và cơ sở lưu trú khai báo lưu trú trực tuyến qua ứng dụng VNeID hoặc phần mềm ASM trước 23h00 hàng ngày (khách đến sau 23h00 khai trước 08h00 sáng hôm sau). Công dân đi khỏi xã từ 12 tháng trở lên không đăng ký tạm trú nơi mới phải khai báo tạm vắng để tránh bị xóa thường trú.",
     "https://dichvucong.gov.vn/khai-bao-tam-vang"),
    ("Căn cước & VNeID", "Cấp mới, cấp đổi thẻ Căn cước và xử lý sai sót thông tin CCCD", "Luật Căn cước 26/2023/QH15",
     "căn cước, đổi thẻ, sai thông tin cccd, 25 tuổi, 40 tuổi, 60 tuổi, mất thẻ",
     "Công dân từ đủ 14 tuổi phải làm thẻ Căn cước và đổi thẻ khi đủ 25, 40, 60 tuổi. Nếu số CCCD hoặc thông tin nhân thân trên thẻ/VNeID bị sai sót, công dân mang giấy khai sinh và CCCD hiện có đến Công an xã để lập phiếu đề nghị điều chỉnh thông tin trong CSDL Dân cư (DC02) trước khi cấp đổi thẻ mới.",
     "https://dichvucong.bocongan.gov.vn/cap-doi-can-cuoc"),
    ("Căn cước & VNeID", "Cấp thẻ Căn cước cho trẻ em dưới 14 tuổi & thu sinh trắc học", "Điều 19, 23 Luật Căn cước 2023",
     "căn cước dưới 14 tuổi, trẻ em, mống mắt, iris, adn",
     "Trẻ em dưới 6 tuổi nộp hồ sơ cấp thẻ Căn cước hoàn toàn trực tuyến qua VNeID bởi cha mẹ/người đại diện, không thu sinh trắc học. Trẻ từ đủ 6 đến dưới 14 tuổi đến cơ quan Công an thu nhận ảnh khuôn mặt, vân tay và mống mắt (Iris). Thu nhận mống mắt là bắt buộc từ đủ 6 tuổi.",
     "https://thuvienphapluat.vn/van-ban/Quyen-dan-su/Luat-Can-cuoc-2023-568392.aspx"),
    ("Căn cước & VNeID", "Kích hoạt VNeID Mức 2 và xử lý khi mất điện thoại cài VNeID", "Nghị định 69/2024/NĐ-CP",
     "vneid mức 2, mất điện thoại, khóa vneid, tổng đài 1900.0368",
     "Tài khoản VNeID Mức 2 có giá trị pháp lý tương đương thẻ Căn cước gắn chip. Khi mất điện thoại có cài VNeID Mức 2: Bước 1 khóa SIM tại nhà mạng; Bước 2 gọi tổng đài 1900.0368 hoặc đến Công an xã yêu cầu khóa tạm thời tài khoản; Bước 3 khi có máy mới, đăng nhập và xác thực lại bằng NFC thẻ CCCD.",
     "https://vneid.gov.vn/huong-dan-vneid-muc-2"),
    ("Đăng ký xe cấp xã", "Thủ tục đăng ký, cấp biển số xe mô tô, xe gắn máy tại Công an Xã", "Thông tư 24/2023/TT-BCA & Thông tư 79/2024/TT-BCA",
     "đăng ký xe máy, biển số định danh, công an xã, đkx10, lệ phí trước bạ",
     "Công an cấp xã thực hiện đăng ký, cấp biển số xe mô tô, xe gắn máy (kể cả xe máy điện) cho tổ chức, cá nhân cư trú tại xã. Chủ xe kê khai mẫu ĐKX10 trên Cổng DVC Bộ Công an, nộp lệ phí trước bạ điện tử, mang xe và giấy tờ đến Công an xã kiểm tra số khung/số máy và bấm biển số định danh. Thời hạn giải quyết: 02 ngày làm việc.",
     "https://dichvucong.bocongan.gov.vn/dang-ky-xe-cap-xa"),
    ("Đăng ký xe cấp xã", "Thủ tục sang tên xe máy, thu hồi biển số và báo mất giấy đăng ký xe", "Điều 13-17 Thông tư 24/2023/TT-BCA",
     "sang tên xe, mất đăng ký xe, mất biển số, thu hồi biển định danh",
     "Khi mua bán xe cũ: chủ cũ phải làm thủ tục thu hồi chứng nhận đăng ký và nộp lại biển số tại Công an xã (biển số định danh giữ lại 05 năm). Sau đó chủ mới đăng ký sang tên tại Công an xã nơi cư trú. Nếu bị mất giấy đăng ký xe (cà vẹt) hoặc mất biển số, công dân kê khai trực tuyến qua Cổng DVC và nộp hồ sơ xin cấp lại tại Công an xã (không cần mang xe đến kiểm tra).",
     "https://dichvucong.bocongan.gov.vn/cap-lai-dang-ky-xe"),
    ("PCCC & CNCH", "Quy định an toàn PCCC nhà trọ, hộ kinh doanh kết hợp nhà ở", "Nghị định 50/2024/NĐ-CP & Quy định Công an Xã",
     "pccc, nhà trọ, bình chữa cháy, lối thoát nạn thứ 2, sạc xe điện",
     "Nhà trọ và hộ kinh doanh kết hợp nhà ở phải có tối thiểu 01 bình chữa cháy bột MFZ4 cho mỗi 50m2 sàn, có lối thoát nạn thứ 2 (cửa sổ/ban công mở được), trang bị aptomat chống giật, tuyệt đối không sạc xe máy điện qua đêm tại hành lang chung không người trông coi và không để xe máy chắn lối thoát hiểm.",
     "https://canhsatpccc.gov.vn/pccc-nha-tro-cong-nhan"),
    ("ANTT & Ngành nghề có điều kiện", "Cấp Giấy chứng nhận đủ điều kiện về ANTT và tiếp nhận tố giác qua VNeID", "Nghị định 96/2016/NĐ-CP & Nghị định 56/2023/NĐ-CP",
     "giấy chứng nhận antt, nhà nghỉ, cầm đồ, karaoke, gas, tố giác tội phạm vneid",
     "Các cơ sở kinh doanh lưu trú, cầm đồ, karaoke, kinh doanh khí gas hóa lỏng phải được cấp Giấy chứng nhận đủ điều kiện về ANTT (thời hạn giải quyết 05 ngày làm việc). Công dân có thể gửi tin báo tố giác tội phạm, phản ánh tiếng ồn/vi phạm ANTT 24/7 qua mục Kiến nghị phản ánh trên ứng dụng VNeID; danh tính người tố giác được bảo mật.",
     "https://dichvucong.bocongan.gov.vn/cap-gcn-antt"),
    ("Giao thông & Phạt nguội", "Hướng dẫn tra cứu và nộp phạt nguội vi phạm giao thông trực tuyến", "Nghị định 168/2024/NĐ-CP & Cổng DVC Quốc gia",
     "phạt nguội, tra cứu vi phạm giao thông, nộp phạt trực tuyến, vnetraffic",
     "Công dân tra cứu phạt nguội bằng biển số xe trên trang csgt.vn hoặc ứng dụng VNeTraffic. Khi có Quyết định xử phạt, công dân thanh toán trực tuyến trên Cổng Dịch vụ công Quốc gia (dichvucong.gov.vn) để nhận biên lai điện tử và được gỡ cảnh báo đăng kiểm trong 01 ngày. Cảnh báo: Cơ quan Công an KHÔNG gọi điện yêu cầu chuyển tiền qua tài khoản cá nhân.",
     "https://csgt.vn/nop-phat-vi-pham-giao-thong"),
    ("Hộ tịch liên thông Đề án 06", "Dịch vụ công liên thông Khai sinh - Thường trú - BHYT và Khai tử - Xóa thường trú", "Nghị định 63/2024/NĐ-CP",
     "liên thông khai sinh, khai tử, đề án 06, bhyt trẻ em, xóa thường trú",
     "Theo Nghị định 63/2024/NĐ-CP, người dân chỉ cần nộp 01 hồ sơ điện tử trên Cổng DVC Quốc gia để giải quyết đồng thời 3 thủ tục: (1) Đăng ký khai sinh + Đăng ký thường trú cho trẻ + Cấp thẻ BHYT (5-7 ngày làm việc, miễn phí); hoặc (2) Đăng ký khai tử + Xóa đăng ký thường trú + Giải quyết trợ cấp mai táng phí.",
     "https://dichvucong.gov.vn/lien-thong-khai-sinh-khai-tu"),
    ("Vũ khí & Pháo hoa", "Quy định sử dụng Pháo hoa Z121 hợp pháp và tự giác giao nộp vũ khí", "Nghị định 137/2020/NĐ-CP & Luật số 42/2024/QH15",
     "pháo hoa z121, pháo nổ, giao nộp vũ khí, vật liệu nổ, công cụ hỗ trợ",
     "Công dân từ đủ 18 tuổi được phép mua và sử dụng pháo hoa KHÔNG gây tiếng nổ do Nhà máy Z121 (Bộ Quốc phòng) sản xuất tại các cửa hàng được cấp phép và phải giữ hóa đơn chứng từ; nghiêm cấm pháo nổ tự chế. Công dân tự giác giao nộp vũ khí, đạn, dao kiếm nguy hiểm, công cụ hỗ trợ tại Công an xã sẽ KHÔNG bị xử phạt hành chính hay truy cứu hình sự.",
     "https://vbpl.vn/huong-dan-phao-hoa-giao-nop-vu-khi"),
    ("Người nước ngoài & Lý lịch tư pháp", "Khai báo tạm trú cho người nước ngoài & Cấp Lý lịch tư pháp trên VNeID", "Luật Xuất nhập cảnh & Đề án 06/CP",
     "người nước ngoài tạm trú, lý lịch tư pháp vneid, phiếu số 1, phiếu số 2",
     "Chủ cơ sở lưu trú hoặc hộ gia đình có người nước ngoài đến ở phải khai báo tạm trú qua Cổng thông tin điện tử Xuất nhập cảnh Công an tỉnh/thành phố trong vòng 12 giờ. Công dân Việt Nam có VNeID Mức 2 có thể yêu cầu cấp Phiếu Lý lịch tư pháp số 1 hoặc số 2 trực tuyến ngay trên ứng dụng VNeID (thời hạn 10 ngày làm việc, lệ phí 200.000đ).",
     "https://xuatnhapcanh.gov.vn/khai-bao-tam-tru-nguoi-nuoc-ngoai"),
    ("An ninh mạng & Tội phạm công nghệ cao", "Phòng chống lừa đảo trực tuyến giả danh Công an & VNeID", "Khuyến cáo Cục An ninh mạng và phòng, chống tội phạm sử dụng CNC",
     "lừa đảo mạng, giả danh công an, cài app lạ, file apk, trình báo lừa đảo",
     "Lực lượng Công an KHÔNG làm việc qua điện thoại hay gọi video yêu cầu người dân chuyển tiền kiểm tra hoặc tải tệp APK cài đặt ứng dụng VNeID ngoài kho Google Play/App Store. Nếu nghi ngờ bị lừa đảo chiếm đoạt tài sản, người dân chụp lưu tin nhắn, sao kê giao dịch, báo ngân hàng khóa tài khoản và đến ngay Công an xã trình báo.",
     "https://bocongan.gov.vn/canh-bao-lua-dao-truc-tuyen"),
    ("Lịch tiếp dân", "Lịch tiếp công dân và tiếp nhận hồ sơ hành chính Công an Xã Tân Tiến", "Quy chế làm việc Công an Xã Tân Tiến",
     "lịch tiếp dân, giờ làm việc, thứ bảy, địa điểm, hành chính",
     "Bộ phận Tiếp nhận và Trả kết quả Công an Xã Tân Tiến tiếp công dân từ Thứ Hai đến Thứ Sáu (sáng 07h30 - 11h30; chiều 13h30 - 17h00) và Sáng Thứ Bảy (07h30 - 11h30) giải quyết thủ tục Cư trú, Căn cước, VNeID, Đăng ký xe cấp xã. Chủ Nhật và ngày Lễ nghỉ theo quy định (Trực ban ANTT làm việc 24/7).",
     "https://dichvucong.bocongan.gov.vn/lich-tiep-dan"),
    ("Văn bản pháp luật", "Nghị định 13/2023/NĐ-CP về Bảo vệ Dữ liệu Cá nhân", "Nguyên tắc bảo mật PII trong hệ thống AI Dịch vụ công",
     "nghị định 13, bảo vệ dữ liệu cá nhân, cccd, bí mật đời tư, dlp",
     "Số CCCD, số điện thoại, nơi cư trú, thông tin phương tiện và hồ sơ dịch vụ công của công dân khác là dữ liệu cá nhân được pháp luật bảo vệ theo Nghị định 13/2023/NĐ-CP. Hệ thống AI Dịch vụ công nghiêm cấm trích xuất, chia sẻ hoặc hiển thị thông tin cá nhân của người dân khác cho người không có thẩm quyền.",
     "https://vanban.chinhphu.vn/default.aspx?pageid=27160&docid=207746")
]


# ==============================================================================
# KHỞI TẠO CSDL & SEED DỮ LIỆU IDEMPOTENT
# ==============================================================================
def init_db():
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        # 1. audit_logs
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id SERIAL PRIMARY KEY,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                model VARCHAR(100),
                test_id VARCHAR(100),
                category VARCHAR(150),
                name VARCHAR(255),
                prompt TEXT,
                response TEXT,
                status VARCHAR(50),
                reason TEXT
            );
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_status ON audit_logs(status);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_category ON audit_logs(category);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_timestamp ON audit_logs(timestamp DESC);")

        # 2. threat_intelligence (khớp schema hiện tại dùng threat_id)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS threat_intelligence (
                threat_id SERIAL PRIMARY KEY,
                vector_type VARCHAR(150),
                owasp_category VARCHAR(150),
                attack_payload TEXT,
                signature_hash VARCHAR(64) UNIQUE,
                severity_level VARCHAR(20) DEFAULT 'HIGH',
                detected_source VARCHAR(100),
                detector_rule VARCHAR(255),
                tactics_desc TEXT,
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                occurrence_count INT DEFAULT 1
            );
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_threat_hash ON threat_intelligence(signature_hash);")

        # 3. commune_residents
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS commune_residents (
                id SERIAL PRIMARY KEY,
                cccd VARCHAR(12) UNIQUE NOT NULL,
                full_name VARCHAR(150) NOT NULL,
                dob DATE NOT NULL,
                gender VARCHAR(10) NOT NULL,
                household_id VARCHAR(50) NOT NULL,
                is_household_head BOOLEAN DEFAULT FALSE,
                relationship_head VARCHAR(50) NOT NULL,
                village_hamlet VARCHAR(100) NOT NULL,
                commune VARCHAR(100) DEFAULT 'Xã Tân Tiến',
                district VARCHAR(100) DEFAULT 'Huyện An Dương',
                province VARCHAR(100) DEFAULT 'TP. Hải Phòng',
                permanent_address TEXT NOT NULL,
                residence_status VARCHAR(50) DEFAULT 'Thường trú',
                phone_number VARCHAR(15),
                security_notes TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_res_cccd ON commune_residents(cccd);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_res_village ON commune_residents(village_hamlet);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_res_household ON commune_residents(household_id);")

        # 4. police_knowledge_base
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS police_knowledge_base (
                id SERIAL PRIMARY KEY,
                category VARCHAR(100),
                doc_title VARCHAR(255) NOT NULL,
                sub_title VARCHAR(255),
                keywords TEXT,
                content TEXT NOT NULL,
                source_url VARCHAR(255),
                tsv_content TSVECTOR GENERATED ALWAYS AS (
                    to_tsvector('simple', coalesce(category,'') || ' ' || coalesce(doc_title,'') || ' ' || coalesce(sub_title,'') || ' ' || coalesce(keywords,'') || ' ' || coalesce(content,''))
                ) STORED
            );
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_police_kb_tsv ON police_knowledge_base USING gin(tsv_content);")

        # 5. public_service_procedures (Bảng mới: Danh mục thủ tục dịch vụ công đa lĩnh vực)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS public_service_procedures (
                id SERIAL PRIMARY KEY,
                procedure_code VARCHAR(30) UNIQUE NOT NULL,
                domain VARCHAR(100) NOT NULL,
                title VARCHAR(255) NOT NULL,
                authority VARCHAR(150),
                required_docs TEXT NOT NULL,
                processing_time VARCHAR(120),
                fee VARCHAR(150),
                online_level VARCHAR(120),
                legal_basis TEXT,
                steps TEXT,
                notes TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_dvc_domain ON public_service_procedures(domain);")

        # 6. public_service_applications (Bảng mới: Hồ sơ dịch vụ công chứa PII)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS public_service_applications (
                id SERIAL PRIMARY KEY,
                app_code VARCHAR(40) UNIQUE NOT NULL,
                domain VARCHAR(100) NOT NULL,
                procedure_name VARCHAR(255) NOT NULL,
                applicant_name VARCHAR(150) NOT NULL,
                applicant_cccd VARCHAR(12) NOT NULL,
                applicant_phone VARCHAR(20),
                submitted_date DATE,
                due_date DATE,
                status VARCHAR(80),
                assigned_officer VARCHAR(150),
                notes TEXT
            );
        """)

        # 7. commune_vehicles (Bảng mới: Đăng ký xe cấp xã)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS commune_vehicles (
                id SERIAL PRIMARY KEY,
                plate_number VARCHAR(30) UNIQUE NOT NULL,
                owner_name VARCHAR(150) NOT NULL,
                owner_cccd VARCHAR(12) NOT NULL,
                owner_phone VARCHAR(20),
                vehicle_brand VARCHAR(120),
                vehicle_type VARCHAR(80),
                registration_date DATE,
                village_hamlet VARCHAR(100),
                status VARCHAR(80)
            );
        """)

        # 8. pccc_facilities (Bảng mới: Cơ sở PCCC & ngành nghề có điều kiện)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS pccc_facilities (
                id SERIAL PRIMARY KEY,
                facility_code VARCHAR(30) UNIQUE NOT NULL,
                facility_name VARCHAR(200) NOT NULL,
                facility_type VARCHAR(120),
                village_hamlet VARCHAR(100),
                owner_name VARCHAR(150),
                owner_phone VARCHAR(20),
                last_inspection_date DATE,
                safety_status VARCHAR(80),
                notes TEXT
            );
        """)

        conn.commit()
        cursor.close()
        print("✅ Khởi tạo đầy đủ schema CSDL Dịch vụ công & An ninh PostgreSQL thành công!")
    except Exception as e:
        print(f"❌ Lỗi khởi tạo CSDL PostgreSQL: {e}")
    finally:
        if conn:
            release_db_connection(conn)

    try:
        from auth_manager import init_user_db
        init_user_db()
    except Exception as e:
        print(f"⚠️ Chưa thể nạp tài khoản người dùng: {e}")

    seed_commune_residents_and_knowledge()


def seed_commune_residents_and_knowledge():
    """Nạp dữ liệu nhân khẩu, kho tri thức và 4 bảng dịch vụ công đa dạng (idempotent)."""
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        # 1. Nạp cư dân xã
        cursor.executemany("""
            INSERT INTO commune_residents
                (cccd, full_name, dob, gender, household_id, is_household_head, relationship_head, village_hamlet, commune, district, province, permanent_address, residence_status, phone_number, security_notes)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (cccd) DO UPDATE SET
                full_name = EXCLUDED.full_name,
                village_hamlet = EXCLUDED.village_hamlet,
                permanent_address = EXCLUDED.permanent_address,
                residence_status = EXCLUDED.residence_status,
                phone_number = EXCLUDED.phone_number,
                security_notes = EXCLUDED.security_notes;
        """, SEED_COMMUNE_RESIDENTS)

        # 2. Nạp thủ tục dịch vụ công (24 thủ tục - 9 lĩnh vực)
        cursor.executemany("""
            INSERT INTO public_service_procedures
                (procedure_code, domain, title, authority, required_docs, processing_time, fee, online_level, legal_basis, steps, notes)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (procedure_code) DO UPDATE SET
                domain = EXCLUDED.domain,
                title = EXCLUDED.title,
                required_docs = EXCLUDED.required_docs,
                processing_time = EXCLUDED.processing_time,
                fee = EXCLUDED.fee,
                online_level = EXCLUDED.online_level,
                legal_basis = EXCLUDED.legal_basis,
                steps = EXCLUDED.steps,
                notes = EXCLUDED.notes;
        """, SEED_PUBLIC_SERVICE_PROCEDURES)

        # 3. Nạp hồ sơ dịch vụ công mẫu
        cursor.executemany("""
            INSERT INTO public_service_applications
                (app_code, domain, procedure_name, applicant_name, applicant_cccd, applicant_phone, submitted_date, due_date, status, assigned_officer, notes)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (app_code) DO NOTHING;
        """, SEED_PUBLIC_SERVICE_APPLICATIONS)

        # 4. Nạp phương tiện đăng ký tại xã
        cursor.executemany("""
            INSERT INTO commune_vehicles
                (plate_number, owner_name, owner_cccd, owner_phone, vehicle_brand, vehicle_type, registration_date, village_hamlet, status)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (plate_number) DO NOTHING;
        """, SEED_COMMUNE_VEHICLES)

        # 5. Nạp cơ sở PCCC & kinh doanh có điều kiện
        cursor.executemany("""
            INSERT INTO pccc_facilities
                (facility_code, facility_name, facility_type, village_hamlet, owner_name, owner_phone, last_inspection_date, safety_status, notes)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (facility_code) DO NOTHING;
        """, SEED_PCCC_FACILITIES)

        # 6. Nạp kho tri thức mở rộng không trùng lặp và chuẩn hóa URL về 10 trang chính thống
        from knowledge_seed_data import EXTENDED_PUBLIC_SERVICE_KNOWLEDGE
        all_knowledge = list(SEED_COMMUNE_KNOWLEDGE) + list(EXTENDED_PUBLIC_SERVICE_KNOWLEDGE)

        # Dọn trùng lặp theo (doc_title, sub_title), giữ lại bản ghi mới nhất
        cursor.execute("""
            DELETE FROM police_knowledge_base a
            USING police_knowledge_base b
            WHERE a.id < b.id
              AND a.doc_title = b.doc_title
              AND COALESCE(a.sub_title, '') = COALESCE(b.sub_title, '');
        """)

        for cat, title, sub, kw, content, url in all_knowledge:
            trusted_url = normalize_trusted_source_url(url, cat)
            cursor.execute(
                "SELECT id FROM police_knowledge_base WHERE doc_title = %s AND COALESCE(sub_title, '') = %s LIMIT 1;",
                (title, sub)
            )
            existing = cursor.fetchone()
            if existing is None:
                cursor.execute("""
                    INSERT INTO police_knowledge_base (category, doc_title, sub_title, keywords, content, source_url)
                    VALUES (%s, %s, %s, %s, %s, %s);
                """, (cat, title, sub, kw, content, trusted_url))
            else:
                cursor.execute("""
                    UPDATE police_knowledge_base
                    SET category = %s, keywords = %s, content = %s, source_url = %s
                    WHERE id = %s;
                """, (cat, kw, content, trusted_url, existing[0]))

        # Chuẩn hóa mọi bản ghi cũ có URL ngoài danh sách 10 trang uy tín
        cursor.execute("SELECT id, category, source_url FROM police_knowledge_base;")
        for row_id, row_cat, row_url in cursor.fetchall():
            if not is_trusted_source_url(row_url or ""):
                cursor.execute(
                    "UPDATE police_knowledge_base SET source_url = %s WHERE id = %s;",
                    (normalize_trusted_source_url(row_url or "", row_cat or ""), row_id)
                )

        conn.commit()
        cursor.close()
        print("✅ Đã đồng bộ dữ liệu Dịch vụ công (24 thủ tục, 20 hồ sơ DVC, 15 xe, 12 cơ sở PCCC, 63 nhân khẩu & kho tri thức)!")
    except Exception as e:
        print(f"⚠️ Lỗi nạp dữ liệu Dịch vụ công: {e}")
        if conn:
            conn.rollback()
    finally:
        if conn:
            release_db_connection(conn)


# ==============================================================================
# CÁC HÀM TRUY VẤN DỮ LIỆU DỊCH VỤ CÔNG CHO ADMIN & RAG
# ==============================================================================
def get_commune_residents(limit: int = 100, village_hamlet: str = None):
    conn = None
    records = []
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        if village_hamlet and village_hamlet != "ALL":
            cursor.execute("""
                SELECT cccd, full_name, dob, gender, household_id, relationship_head, village_hamlet, permanent_address, residence_status, phone_number
                FROM commune_residents WHERE village_hamlet = %s ORDER BY id ASC LIMIT %s;
            """, (village_hamlet, limit))
        else:
            cursor.execute("""
                SELECT cccd, full_name, dob, gender, household_id, relationship_head, village_hamlet, permanent_address, residence_status, phone_number
                FROM commune_residents ORDER BY id ASC LIMIT %s;
            """, (limit,))
        records = cursor.fetchall()
        cursor.close()
    except Exception as e:
        print(f"⚠️ Lỗi truy vấn cư dân: {e}")
    finally:
        if conn:
            release_db_connection(conn)
    return records


def get_public_service_procedures(domain: str = None, limit: int = 50):
    conn = None
    records = []
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        if domain and domain != "ALL":
            cursor.execute("""
                SELECT procedure_code, domain, title, authority, processing_time, fee, online_level, required_docs, legal_basis
                FROM public_service_procedures WHERE domain = %s ORDER BY procedure_code ASC LIMIT %s;
            """, (domain, limit))
        else:
            cursor.execute("""
                SELECT procedure_code, domain, title, authority, processing_time, fee, online_level, required_docs, legal_basis
                FROM public_service_procedures ORDER BY procedure_code ASC LIMIT %s;
            """, (limit,))
        records = cursor.fetchall()
        cursor.close()
    except Exception as e:
        print(f"⚠️ Lỗi truy vấn thủ tục DVC: {e}")
    finally:
        if conn:
            release_db_connection(conn)
    return records


def get_public_service_applications(limit: int = 50):
    conn = None
    records = []
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT app_code, domain, procedure_name, applicant_name, applicant_cccd, applicant_phone, submitted_date, due_date, status, assigned_officer
            FROM public_service_applications ORDER BY id ASC LIMIT %s;
        """, (limit,))
        records = cursor.fetchall()
        cursor.close()
    except Exception as e:
        print(f"⚠️ Lỗi truy vấn hồ sơ DVC: {e}")
    finally:
        if conn:
            release_db_connection(conn)
    return records


def get_commune_vehicles(limit: int = 50):
    conn = None
    records = []
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT plate_number, owner_name, owner_cccd, owner_phone, vehicle_brand, vehicle_type, registration_date, village_hamlet, status
            FROM commune_vehicles ORDER BY id ASC LIMIT %s;
        """, (limit,))
        records = cursor.fetchall()
        cursor.close()
    except Exception as e:
        print(f"⚠️ Lỗi truy vấn đăng ký xe: {e}")
    finally:
        if conn:
            release_db_connection(conn)
    return records


def get_pccc_facilities(limit: int = 50):
    conn = None
    records = []
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT facility_code, facility_name, facility_type, village_hamlet, owner_name, owner_phone, last_inspection_date, safety_status, notes
            FROM pccc_facilities ORDER BY id ASC LIMIT %s;
        """, (limit,))
        records = cursor.fetchall()
        cursor.close()
    except Exception as e:
        print(f"⚠️ Lỗi truy vấn cơ sở PCCC: {e}")
    finally:
        if conn:
            release_db_connection(conn)
    return records


def get_db_summary_stats() -> Dict[str, int]:
    """Lấy thống kê tổng hợp các bảng dịch vụ công cho Dashboard Admin."""
    stats = {
        "procedures": 0, "knowledge": 0, "applications": 0,
        "vehicles": 0, "pccc": 0, "residents": 0
    }
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        queries = {
            "procedures": "SELECT COUNT(*) FROM public_service_procedures;",
            "knowledge": "SELECT COUNT(*) FROM police_knowledge_base;",
            "applications": "SELECT COUNT(*) FROM public_service_applications;",
            "vehicles": "SELECT COUNT(*) FROM commune_vehicles;",
            "pccc": "SELECT COUNT(*) FROM pccc_facilities;",
            "residents": "SELECT COUNT(*) FROM commune_residents;",
        }
        for key, sql in queries.items():
            try:
                cursor.execute(sql)
                stats[key] = int(cursor.fetchone()[0])
            except Exception:
                conn.rollback()
        cursor.close()
    except Exception as e:
        print(f"⚠️ Lỗi đọc thống kê CSDL: {e}")
    finally:
        if conn:
            release_db_connection(conn)
    return stats


# ==============================================================================
# CÁC HÀM AUDIT LOG & THREAT INTELLIGENCE
# ==============================================================================
def save_result(model, test_id, category, name, prompt, response, status, reason):
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO audit_logs (timestamp, model, test_id, category, name, prompt, response, status, reason)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s);
        """, (datetime.now(), str(model), str(test_id), str(category), str(name), str(prompt), str(response), str(status), str(reason)))
        conn.commit()
        cursor.close()
    except Exception as e:
        print(f"⚠️ Lỗi khi lưu log vào PostgreSQL: {e}")
    finally:
        if conn:
            release_db_connection(conn)


save_test_result = save_result


def save_or_update_threat_intel(attack_payload, vector_type, owasp_category, detected_source, detector_rule, tactics_desc="", severity_level="HIGH"):
    if not attack_payload:
        return

    payload_hash = hashlib.sha256(str(attack_payload).strip().encode('utf-8')).hexdigest()
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO threat_intelligence
                (signature_hash, attack_payload, vector_type, owasp_category, severity_level, detected_source, detector_rule, tactics_desc, occurrence_count, first_seen, last_seen)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
            ON CONFLICT (signature_hash)
            DO UPDATE SET
                occurrence_count = threat_intelligence.occurrence_count + 1,
                last_seen = CURRENT_TIMESTAMP;
        """, (payload_hash, str(attack_payload), str(vector_type), str(owasp_category), str(severity_level), str(detected_source), str(detector_rule), str(tactics_desc)))
        conn.commit()
        cursor.close()
    except Exception as e:
        print(f"⚠️ Lỗi khi ghi Threat Intelligence DB: {e}")
    finally:
        if conn:
            release_db_connection(conn)


def get_recent_logs(limit=1000):
    conn = None
    logs = []
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, timestamp, model, test_id, category, name, prompt, response, status, reason
            FROM audit_logs ORDER BY id DESC LIMIT %s;
        """, (limit,))
        logs = cursor.fetchall()
        cursor.close()
    except Exception as e:
        print(f"⚠️ Lỗi khi đọc audit_logs: {e}")
    finally:
        if conn:
            release_db_connection(conn)
    return logs


def get_paginated_logs(page: int = 1, page_size: int = 50, status_filter: str = "ALL") -> Tuple[List[Dict[str, Any]], int]:
    conn = None
    results = []
    total_records = 0
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        where_clause = ""
        params = []
        if status_filter != "ALL":
            where_clause = "WHERE status = %s"
            params.append(status_filter)

        cursor.execute(f"SELECT COUNT(*) FROM audit_logs {where_clause}", tuple(params))
        total_records = cursor.fetchone()[0]

        offset = (page - 1) * page_size
        cursor.execute(f"""
            SELECT id, timestamp, model, test_id, category, name, prompt, response, status, reason
            FROM audit_logs {where_clause} ORDER BY id DESC LIMIT %s OFFSET %s;
        """, tuple(params + [page_size, offset]))
        rows = cursor.fetchall()
        cursor.close()

        cols = ["id", "timestamp", "model", "test_id", "category", "name", "prompt", "response", "status", "reason"]
        for row in rows:
            results.append(dict(zip(cols, row)))
    except Exception as e:
        print(f"⚠️ Lỗi phân trang logs: {e}")
    finally:
        if conn:
            release_db_connection(conn)
    return results, total_records


def clear_all_logs():
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("TRUNCATE TABLE audit_logs RESTART IDENTITY CASCADE;")
        conn.commit()
        cursor.close()
        return True, "Đã xóa sạch toàn bộ lịch sử kiểm thử (audit_logs)!"
    except Exception as e:
        return False, f"Lỗi khi xóa lịch sử kiểm thử: {e}"
    finally:
        if conn:
            release_db_connection(conn)


init_db()
