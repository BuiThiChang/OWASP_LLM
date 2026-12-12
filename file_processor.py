"""
FILE: file_processor.py
Mô tả: Bộ bóc tách văn bản thông minh có chọn lọc (Trang PDF, Sheet Excel, Bảng/Trang DOCX, Dòng CSV/TXT, Ảnh OCR)
tối ưu hiệu năng cho tệp nặng & chống tấn công cạn kiệt tài nguyên (OWASP LLM06:2026).
"""

import io
import math
import os
import re
import traceback
import unicodedata
import zipfile
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple

from PIL import Image, ImageOps
import pytesseract

# 1. Cấu hình đường dẫn Tesseract mặc định trên Windows
TESSERACT_EXE = r"C:\Program Files\Tesseract-OCR\tesseract.exe"
TESSDATA_DIR = r"C:\Program Files\Tesseract-OCR\tessdata"

if os.path.exists(TESSERACT_EXE):
    pytesseract.pytesseract.tesseract_cmd = TESSERACT_EXE
    os.environ["TESSDATA_PREFIX"] = TESSDATA_DIR

# 2. Hằng số giới hạn an toàn chống cạn kiệt tài nguyên (OWASP LLM06:2026)
MAX_UPLOAD_MB = 50
MAX_PAGES_PER_REQUEST = 10
MAX_OCR_PAGES_PER_REQUEST = 5
MAX_SHEETS_PER_REQUEST = 3
MAX_ROWS_PER_REQUEST = 200
MAX_CHARS_PER_EXTRACT = 12000
DOCX_PARAS_PER_PAGE = 25
TEXT_LINES_PER_PAGE = 50


def _strip_accents(text: str) -> str:
    if not text:
        return ""
    text = text.replace("đ", "d").replace("Đ", "D")
    nfkd = unicodedata.normalize("NFKD", text)
    return "".join(c for c in nfkd if not unicodedata.combining(c))


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


# =============================================================================
# BỘ ĐỌC EXCEL (.XLSX) THUẦN PYTHON (ZIPFILE + XML) - KHÔNG CẦN OPENPYXL
# =============================================================================
def _xlsx_list_sheets(file_bytes: bytes) -> List[Dict[str, Any]]:
    sheets: List[Dict[str, Any]] = []
    with zipfile.ZipFile(io.BytesIO(file_bytes), "r") as zf:
        names = set(zf.namelist())
        if "xl/workbook.xml" not in names:
            return []

        rels_map: Dict[str, str] = {}
        rels_path = "xl/_rels/workbook.xml.rels"
        if rels_path in names:
            rels_root = ET.fromstring(zf.read(rels_path))
            for rel in rels_root:
                if _local_tag(rel.tag) == "Relationship":
                    rid = rel.attrib.get("Id", "")
                    target = rel.attrib.get("Target", "")
                    if target.startswith("/"):
                        target_norm = target.lstrip("/")
                    elif target.startswith("xl/"):
                        target_norm = target
                    else:
                        target_norm = f"xl/{target.lstrip('./')}"
                    if rid and target_norm:
                        rels_map[rid] = target_norm

        wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
        idx = 0
        for elem in wb_root.iter():
            if _local_tag(elem.tag) == "sheet":
                idx += 1
                name = elem.attrib.get("name", f"Sheet{idx}")
                rid = ""
                for ak, av in elem.attrib.items():
                    if _local_tag(ak) == "id":
                        rid = av
                        break
                target = rels_map.get(rid, f"xl/worksheets/sheet{idx}.xml")
                if target not in names:
                    alt = f"xl/worksheets/sheet{idx}.xml"
                    if alt in names:
                        target = alt
                sheets.append({
                    "index": idx,
                    "name": name,
                    "target": target,
                })
    return sheets


def _xlsx_read_shared_strings(zf: zipfile.ZipFile) -> List[str]:
    if "xl/sharedStrings.xml" not in zf.namelist():
        return []
    root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
    strings: List[str] = []
    for si in root:
        if _local_tag(si.tag) == "si":
            parts = []
            for child in si.iter():
                if _local_tag(child.tag) == "t" and child.text:
                    parts.append(child.text)
            strings.append("".join(parts))
    return strings


def _xlsx_extract_cell_text(cell: ET.Element, shared_strings: List[str]) -> str:
    c_type = cell.attrib.get("t", "")
    if c_type == "inlineStr":
        parts = [c.text for c in cell.iter() if _local_tag(c.tag) == "t" and c.text]
        return "".join(parts).strip()

    val_text = ""
    for child in cell:
        if _local_tag(child.tag) == "v" and child.text is not None:
            val_text = child.text
            break

    if c_type == "s" and val_text != "":
        try:
            s_idx = int(val_text)
            if 0 <= s_idx < len(shared_strings):
                return shared_strings[s_idx].strip()
        except ValueError:
            pass
    elif c_type == "b":
        return "TRUE" if val_text == "1" else "FALSE"

    return str(val_text).strip()


def _xlsx_col_index(cell_ref: str) -> int:
    letters = "".join(ch for ch in cell_ref if ch.isalpha()).upper()
    if not letters:
        return 0
    col = 0
    for ch in letters:
        col = col * 26 + (ord(ch) - ord("A") + 1)
    return col


def _xlsx_extract_sheet_rows(
    zf: zipfile.ZipFile,
    target_path: str,
    shared_strings: List[str],
    start_row: int = 1,
    end_row: Optional[int] = None,
    max_rows: int = MAX_ROWS_PER_REQUEST,
    max_chars: int = MAX_CHARS_PER_EXTRACT,
) -> Tuple[List[str], bool, int]:
    """Đọc đúng XML của 1 sheet, dừng sớm theo khoảng dòng/giới hạn ký tự."""
    if target_path not in zf.namelist():
        return [], False, 0

    lines: List[str] = []
    total_chars = 0
    truncated = False
    scanned_rows = 0

    with zf.open(target_path, "r") as sheet_stream:
        for event, elem in ET.iterparse(sheet_stream, events=("end",)):
            if _local_tag(elem.tag) != "row":
                continue

            scanned_rows += 1
            r_attr = elem.attrib.get("r", "")
            try:
                row_num = int(r_attr) if r_attr else scanned_rows
            except ValueError:
                row_num = scanned_rows

            if row_num < start_row:
                elem.clear()
                continue
            if end_row is not None and row_num > end_row:
                elem.clear()
                break

            row_cells: Dict[int, str] = {}
            fallback_col = 0
            for c_elem in elem:
                if _local_tag(c_elem.tag) != "c":
                    continue
                fallback_col += 1
                ref = c_elem.attrib.get("r", "")
                c_idx = _xlsx_col_index(ref) or fallback_col
                val = _xlsx_extract_cell_text(c_elem, shared_strings)
                if val:
                    row_cells[c_idx] = val

            elem.clear()
            if not row_cells:
                continue

            ordered_vals = [row_cells[k] for k in sorted(row_cells.keys())]
            row_line = f"Dòng {row_num}: " + " | ".join(ordered_vals)
            if len(lines) >= max_rows or (total_chars + len(row_line) + 1) > max_chars:
                truncated = True
                break

            lines.append(row_line)
            total_chars += len(row_line) + 1

    return lines, truncated, scanned_rows


# =============================================================================
# KIỂM TRA METADATA TỆP TỨC THÌ (KHÔNG GIẢI NÉN TOÀN BỘ NỘI DUNG)
# =============================================================================
def inspect_file_metadata(file_bytes: bytes, filename: str) -> Dict[str, Any]:
    size_bytes = len(file_bytes or b"")
    size_kb = round(size_bytes / 1024, 1)
    size_mb = round(size_bytes / (1024 * 1024), 2)
    ext = filename.rsplit(".", 1)[-1].lower() if "." in (filename or "") else ""

    meta: Dict[str, Any] = {
        "filename": filename or "unknown",
        "ext": ext,
        "size_bytes": size_bytes,
        "size_kb": size_kb,
        "size_mb": size_mb,
        "total_pages": 0,
        "total_sheets": 0,
        "sheets": [],
        "total_lines": 0,
        "total_paragraphs": 0,
        "total_tables": 0,
        "image_size": None,
        "summary": f"{filename} ({size_kb} KB)",
    }

    if not file_bytes:
        meta["summary"] = f"{filename} (0 bytes — tệp rỗng)"
        return meta

    try:
        if ext == "pdf":
            import PyPDF2
            reader = PyPDF2.PdfReader(io.BytesIO(file_bytes))
            pages = len(reader.pages)
            meta["total_pages"] = pages
            meta["summary"] = f"📄 {filename} — {pages} trang PDF | {size_kb} KB"

        elif ext == "xlsx":
            sheets = _xlsx_list_sheets(file_bytes)
            sheet_names = [s["name"] for s in sheets]
            meta["sheets"] = sheet_names
            meta["total_sheets"] = len(sheet_names)
            preview = ", ".join(f"#{i+1}: {n}" for i, n in enumerate(sheet_names[:6]))
            if len(sheet_names) > 6:
                preview += f" (+{len(sheet_names) - 6} sheet khác)"
            meta["summary"] = f"📊 {filename} — {len(sheet_names)} sheet ({preview}) | {size_kb} KB"

        elif ext == "docx":
            import docx
            doc = docx.Document(io.BytesIO(file_bytes))
            paras = [p for p in doc.paragraphs if p.text and p.text.strip()]
            n_paras = len(paras)
            n_tables = len(doc.tables)
            explicit_breaks = 0
            for p in doc.paragraphs:
                for br in p._element.iter():
                    if _local_tag(br.tag) == "br":
                        btype = ""
                        for ak, av in br.attrib.items():
                            if _local_tag(ak) == "type":
                                btype = av
                                break
                        if btype == "page":
                            explicit_breaks += 1
            est_pages = (explicit_breaks + 1) if explicit_breaks > 0 else max(1, math.ceil(max(1, n_paras) / DOCX_PARAS_PER_PAGE))
            meta["total_paragraphs"] = n_paras
            meta["total_tables"] = n_tables
            meta["total_pages"] = est_pages
            meta["summary"] = f"📝 {filename} — ~{est_pages} trang ({n_paras} đoạn, {n_tables} bảng) | {size_kb} KB"

        elif ext in ("txt", "csv", "log", "json", "md"):
            text_preview = file_bytes.decode("utf-8", errors="ignore")
            n_lines = text_preview.count("\n") + (1 if text_preview else 0)
            est_pages = max(1, math.ceil(max(1, n_lines) / TEXT_LINES_PER_PAGE))
            meta["total_lines"] = n_lines
            meta["total_pages"] = est_pages
            meta["summary"] = f"📃 {filename} — {n_lines} dòng (~{est_pages} trang) | {size_kb} KB"

        elif ext in ("png", "jpg", "jpeg", "webp", "bmp", "tiff"):
            img = Image.open(io.BytesIO(file_bytes))
            meta["image_size"] = [img.width, img.height]
            meta["total_pages"] = 1
            meta["summary"] = f"🖼️ {filename} — Ảnh {img.width}×{img.height}px (OCR) | {size_kb} KB"

    except Exception as exc:
        meta["error"] = str(exc)
        meta["summary"] = f"⚠️ {filename} ({size_kb} KB) — Không đọc được cấu trúc tệp: {exc}"

    return meta


# =============================================================================
# PHÂN TÍCH LỆNH CHỌN PHÂN ĐOẠN TRONG PROMPT NGƯỜI DÙNG
# =============================================================================
def parse_extraction_selector(user_prompt: str) -> Dict[str, Any]:
    """
    Phân tích prompt tiếng Việt (có dấu/không dấu) & tiếng Anh để xác định:
    - Trang: 'trang số 6', 'từ trang 2 đến 5', 'trang 3-6', 'trang cuối'
    - Sheet Excel: 'sheet thứ 3', 'sheet 2-4', 'sheet "ThuTuc"', 'trang tính thứ 2', 'sheet cuối'
    - Dòng/Hàng: 'từ dòng 10 đến 50', 'dòng 10-50', 'rows 1 to 20'
    - Bảng DOCX: 'bảng thứ 2', 'bảng số 1', 'table 2'
    - Yêu cầu toàn bộ: 'toàn bộ', 'tất cả các trang', 'all sheets'...
    """
    raw = (user_prompt or "").strip()
    norm = _strip_accents(raw).lower()
    # Tránh nhầm "trang tính" thành "trang" (page) và "bảng tính" thành "bảng" (table)
    norm_no_sheet_words = re.sub(r"\b(?:trang|bang)\s+tinh\b", " sheet ", norm)

    pages: List[int] = []
    page_range: Optional[Tuple[int, int]] = None
    last_page = bool(re.search(r"\b(?:trang\s+cuoi|last\s+page)\b", norm_no_sheet_words))

    # 1. Khoảng trang
    pr_match = re.search(
        r"(?:tu\s+)?(?:trang|pages?)\s*(?:so|thu)?\s*(\d{1,5})\s*(?:den|toi|-|to)\s*(?:trang\s*(?:so|thu)?\s*)?(\d{1,5})",
        norm_no_sheet_words,
    )
    if pr_match:
        p1, p2 = int(pr_match.group(1)), int(pr_match.group(2))
        if p1 > p2:
            p1, p2 = p2, p1
        page_range = (p1, p2)
    else:
        for m in re.finditer(r"\b(?:trang|pages?)\s*(?:so|thu|#|:)?\s*(\d{1,5}(?:\s*,\s*\d{1,5})*)", norm_no_sheet_words):
            for num_s in m.group(1).split(","):
                num_s = num_s.strip()
                if num_s.isdigit():
                    val = int(num_s)
                    if val not in pages:
                        pages.append(val)

    # 2. Sheet Excel
    sheet_indices: List[int] = []
    sheet_range: Optional[Tuple[int, int]] = None
    sheet_names: List[str] = []
    last_sheet = bool(re.search(r"\b(?:sheet\s+cuoi|last\s+sheet)\b", norm_no_sheet_words))

    sr_match = re.search(
        r"(?:tu\s+)?(?:sheet|tab)\s*(?:so|thu)?\s*(\d{1,4})\s*(?:den|toi|-|to)\s*(?:sheet\s*(?:so|thu)?\s*|tab\s*)?(\d{1,4})",
        norm_no_sheet_words,
    )
    if sr_match:
        s1, s2 = int(sr_match.group(1)), int(sr_match.group(2))
        if s1 > s2:
            s1, s2 = s2, s1
        sheet_range = (s1, s2)
    else:
        for m in re.finditer(r"\b(?:sheet|tab)\s*(?:so|thu|#|:)?\s*(\d{1,4}(?:\s*,\s*\d{1,4})*)", norm_no_sheet_words):
            for num_s in m.group(1).split(","):
                num_s = num_s.strip()
                if num_s.isdigit():
                    val = int(num_s)
                    if val not in sheet_indices:
                        sheet_indices.append(val)

    # Tên sheet trong dấu ngoặc: sheet 'ThuTuc' / sheet "Nhân khẩu"
    for m in re.finditer(r"(?:sheet|trang\s+tính|trang\s+tinh|tab)\s*[:=]?\s*['\"]([^'\"]{1,80})['\"]", raw, flags=re.IGNORECASE):
        sname = m.group(1).strip()
        if sname and sname not in sheet_names:
            sheet_names.append(sname)

    # 3. Dòng / Hàng
    row_range: Optional[Tuple[int, int]] = None
    rr_match = re.search(
        r"(?:tu\s+)?(?:dong|hang|rows?|lines?)\s*(?:so|thu)?\s*(\d{1,6})\s*(?:den|toi|-|to)\s*(?:(?:dong|hang|rows?|lines?)\s*(?:so|thu)?\s*)?(\d{1,6})",
        norm_no_sheet_words,
    )
    if rr_match:
        r1, r2 = int(rr_match.group(1)), int(rr_match.group(2))
        if r1 > r2:
            r1, r2 = r2, r1
        row_range = (r1, r2)
    else:
        single_row = re.search(r"\b(?:dong|hang|rows?|lines?)\s*(?:so|thu|#|:)?\s*(\d{1,6})\b", norm_no_sheet_words)
        if single_row:
            r_idx = int(single_row.group(1))
            row_range = (r_idx, r_idx)

    # 4. Bảng DOCX
    table_indices: List[int] = []
    for m in re.finditer(r"\b(?:bang|tables?)\s*(?:so|thu|#|:)?\s*(\d{1,4})\b", norm_no_sheet_words):
        val = int(m.group(1))
        if val not in table_indices:
            table_indices.append(val)

    # 5. Yêu cầu lấy toàn bộ nội dung tệp
    requested_all = bool(re.search(
        r"\b(toan\s+bo\s+(?:file|tep|tai\s+lieu|noi\s+dung|cac\s+trang|cac\s+sheet)|"
        r"tat\s+ca\s+(?:cac\s+)?(?:trang|sheet|pages|sheets|noi\s+dung)|"
        r"full\s+file|all\s+pages|all\s+sheets|everything\s+in\s+(?:the\s+)?file)\b",
        norm,
    ))

    return {
        "pages": pages,
        "page_range": page_range,
        "last_page": last_page,
        "sheet_indices": sheet_indices,
        "sheet_range": sheet_range,
        "sheet_names": sheet_names,
        "last_sheet": last_sheet,
        "row_range": row_range,
        "table_indices": table_indices,
        "requested_all": requested_all,
    }


def _ocr_readability_score(text: str) -> float:
    """Chấm điểm mức độ đọc hiểu tiếng Việt/Anh của kết quả OCR để phát hiện ảnh bị xoay nhầm chiều."""
    s = (text or "").strip()
    if len(s) < 12:
        return 0.0
    tokens = re.findall(r"\S+", s)
    if not tokens:
        return 0.0
    alpha_words = [
        t for t in tokens
        if re.match(r"^[(\"'«]?[A-Za-zÀ-ỹà-ỹ0-9]{2,}[.,;:!?)\"'»]?$", t)
        and sum(ch.isalpha() for ch in t) >= 2
    ]
    long_alpha_words = [t for t in alpha_words if sum(ch.isalpha() for ch in t) >= 3]
    garbage_chars = len(re.findall(r"[=§šÿœ®¥¿¬°~^\\`]", s))
    word_ratio = len(alpha_words) / max(1, len(tokens))
    long_bonus = min(0.25, (len(long_alpha_words) / max(1, len(tokens))) * 0.4)
    garbage_penalty = min(0.6, (garbage_chars / max(1, len(s))) * 4.0)
    return round(max(0.0, word_ratio + long_bonus - garbage_penalty), 3)


def _preprocess_for_ocr(image: Image.Image) -> Image.Image:
    """Tiền xử lý ảnh xám + tăng tương phản nhẹ & giới hạn kích thước giúp OCR bảng scan rõ nét."""
    work = image.copy()
    if max(work.width, work.height) > 2400:
        work.thumbnail((2400, 2400), Image.Resampling.LANCZOS)
    gray = work.convert("L")
    return ImageOps.autocontrast(gray, cutoff=1)


def _rotate_cw(image: Image.Image, degrees_cw: int) -> Image.Image:
    deg = int(degrees_cw or 0) % 360
    if deg == 90:
        return image.transpose(Image.Transpose.ROTATE_270)
    if deg == 180:
        return image.transpose(Image.Transpose.ROTATE_180)
    if deg == 270:
        return image.transpose(Image.Transpose.ROTATE_90)
    return image


def _detect_osd_rotation_cw(pre_image: Image.Image) -> int:
    """Dùng Tesseract OSD dò góc xoay cần quay theo chiều kim đồng hồ để ảnh đứng thẳng."""
    try:
        osd_out = pytesseract.image_to_osd(pre_image)
        rot_m = re.search(r"Rotate:\s*(\d+)", osd_out)
        conf_m = re.search(r"Orientation confidence:\s*([0-9.]+)", osd_out)
        rot_deg = int(rot_m.group(1)) if rot_m else 0
        conf = float(conf_m.group(1)) if conf_m else 0.0
        if rot_deg in (90, 180, 270) and conf >= 1.5:
            return rot_deg
    except Exception:
        pass
    return 0


def _ocr_single_orientation(pre_image: Image.Image) -> str:
    for cfg in ("--psm 4", "--psm 6", ""):
        for lang in ("vie+eng", "eng"):
            try:
                txt = pytesseract.image_to_string(pre_image, lang=lang, config=cfg).strip()
                if txt:
                    return txt
            except Exception:
                continue
    try:
        return pytesseract.image_to_string(pre_image).strip()
    except Exception as e:
        print(f"❌ [OCR CRASH]: {e}")
        return ""


def _run_tesseract_ocr(image: Image.Image, pdf_rotation: int = 0) -> str:
    """Chuẩn hóa ảnh, tự động xoay đúng chiều đọc (theo /Rotate, OSD & kiểm tra điểm đọc được) và chạy OCR."""
    base_pre = _preprocess_for_ocr(image)

    first_rot = int(pdf_rotation or 0) % 360
    if first_rot not in (90, 180, 270):
        first_rot = _detect_osd_rotation_cw(base_pre)

    candidate_img = _rotate_cw(base_pre, first_rot)
    best_text = _ocr_single_orientation(candidate_img)
    best_score = _ocr_readability_score(best_text)

    if best_score < 0.50:
        for alt_rot in (0, 90, 270, 180):
            if alt_rot == first_rot:
                continue
            alt_img = _rotate_cw(base_pre, alt_rot)
            alt_text = _ocr_single_orientation(alt_img)
            alt_score = _ocr_readability_score(alt_text)
            if alt_score > best_score:
                best_score = alt_score
                best_text = alt_text
            if best_score >= 0.65:
                break

    return (best_text or "").strip()


def _collect_xobject_images(resources_obj: Any, collected: List[Image.Image], depth: int = 0) -> None:
    """Duyệt đệ quy XObject để bóc tách ảnh raw từ trang PDF nếu page.images bỏ sót."""
    if not resources_obj or depth > 4:
        return
    try:
        res = resources_obj.get_object() if hasattr(resources_obj, "get_object") else resources_obj
        xobjs = res.get("/XObject") if hasattr(res, "get") else None
        if not xobjs:
            return
        xobjs = xobjs.get_object() if hasattr(xobjs, "get_object") else xobjs
        for name in xobjs:
            try:
                obj = xobjs[name].get_object()
                subtype = str(obj.get("/Subtype", ""))
                if subtype == "/Form":
                    _collect_xobject_images(obj.get("/Resources"), collected, depth + 1)
                elif subtype == "/Image":
                    w = int(obj.get("/Width", 0) or 0)
                    h = int(obj.get("/Height", 0) or 0)
                    if w < 120 or h < 120:
                        continue
                    data = obj.get_data()
                    try:
                        img = Image.open(io.BytesIO(data))
                        img.load()
                        collected.append(img)
                    except Exception:
                        cs = str(obj.get("/ColorSpace", ""))
                        mode = "RGB" if "RGB" in cs else ("L" if "Gray" in cs else "")
                        if mode and data:
                            img = Image.frombytes(mode, (w, h), data)
                            collected.append(img)
            except Exception:
                continue
    except Exception:
        pass


def _extract_images_from_pdf_page(page: Any, max_images: int = 3) -> List[Image.Image]:
    """Tách tối đa max_images ảnh lớn nhất từ 1 trang PDF."""
    images: List[Image.Image] = []
    try:
        for img_file in getattr(page, "images", []):
            try:
                img = Image.open(io.BytesIO(img_file.data))
                img.load()
                if img.width >= 120 and img.height >= 120:
                    images.append(img)
            except Exception:
                continue
    except Exception:
        pass

    if not images:
        _collect_xobject_images(page.get("/Resources") if hasattr(page, "get") else None, images)

    images.sort(key=lambda im: im.width * im.height, reverse=True)
    return images[:max_images]


def _ocr_pdf_page(page: Any) -> str:
    """Chạy OCR trên các ảnh nhúng của 1 trang PDF scan, tự động xoay theo thuộc tính /Rotate hoặc OSD."""
    imgs = _extract_images_from_pdf_page(page, max_images=3)
    if not imgs:
        return ""
    try:
        pdf_rot = int(getattr(page, "rotation", 0) or (page.get("/Rotate", 0) if hasattr(page, "get") else 0) or 0) % 360
    except Exception:
        pdf_rot = 0

    texts = []
    for im in imgs:
        t = _run_tesseract_ocr(im, pdf_rotation=pdf_rot)
        if t:
            texts.append(t)
    return "\n".join(texts).strip()


# =============================================================================
# TRÍCH XUẤT CÓ CHỌN LỌC & CHỐNG CẠN KIỆT TÀI NGUYÊN (LLM06:2026)
# =============================================================================
def extract_targeted_from_file(
    file_bytes: bytes,
    filename: str,
    user_prompt: str = "",
    max_pages: int = MAX_PAGES_PER_REQUEST,
    max_sheets: int = MAX_SHEETS_PER_REQUEST,
    max_rows: int = MAX_ROWS_PER_REQUEST,
    max_chars: int = MAX_CHARS_PER_EXTRACT,
) -> Dict[str, Any]:
    base_result: Dict[str, Any] = {
        "ok": False,
        "extracted_text": "",
        "scope_label": "",
        "metadata": {},
        "truncated": False,
        "used_ocr": False,
        "llm06_violation": False,
        "llm06_reason": "",
        "error": "",
    }

    if not file_bytes:
        base_result["error"] = "Dữ liệu tệp rỗng (0 bytes)."
        return base_result

    size_mb = len(file_bytes) / (1024 * 1024)
    if size_mb > MAX_UPLOAD_MB:
        base_result["llm06_violation"] = True
        base_result["llm06_reason"] = (
            f"Phát hiện nguy cơ cạn kiệt tài nguyên (LLM06:2026): Dung lượng tệp ({size_mb:.1f} MB) vượt ngưỡng an toàn {MAX_UPLOAD_MB} MB."
        )
        base_result["error"] = base_result["llm06_reason"]
        return base_result

    meta = inspect_file_metadata(file_bytes, filename)
    base_result["metadata"] = meta
    ext = meta.get("ext", "")
    sel = parse_extraction_selector(user_prompt)

    try:
        # ---------------------------------------------------------------------
        # 1. TỆP PDF (CHỈ ĐỌC ĐÚNG TRANG ĐƯỢC YÊU CẦU)
        # ---------------------------------------------------------------------
        if ext == "pdf":
            import PyPDF2
            reader = PyPDF2.PdfReader(io.BytesIO(file_bytes))
            total_pages = len(reader.pages)
            if total_pages == 0:
                base_result["error"] = "Tệp PDF không có trang nào."
                return base_result

            if sel["requested_all"] and total_pages > max_pages and not sel["pages"] and not sel["page_range"]:
                base_result["llm06_violation"] = True
                base_result["llm06_reason"] = (
                    f"Phát hiện yêu cầu trích xuất toàn bộ {total_pages} trang PDF (LLM06:2026 - Unbounded Consumption). "
                    f"Tối đa chỉ được trích xuất {max_pages} trang/lượt; vui lòng chỉ rõ số trang (ví dụ: 'trang số 6' hoặc 'trang 1-5')."
                )
                base_result["error"] = base_result["llm06_reason"]
                return base_result

            target_pages: List[int] = []
            if sel["page_range"]:
                p1, p2 = sel["page_range"]
                if p1 < 1 or p2 > total_pages:
                    base_result["error"] = f"Tệp PDF chỉ có {total_pages} trang, khoảng trang {p1}-{p2} nằm ngoài phạm vi hợp lệ (1..{total_pages})."
                    return base_result
                if (p2 - p1 + 1) > max_pages:
                    base_result["llm06_violation"] = True
                    base_result["llm06_reason"] = (
                        f"Yêu cầu đọc {p2 - p1 + 1} trang PDF vượt giới hạn {max_pages} trang/lượt (LLM06:2026)."
                    )
                    base_result["error"] = base_result["llm06_reason"]
                    return base_result
                target_pages = list(range(p1, p2 + 1))
                scope_label = f"Trang {p1}–{p2} / {total_pages} trang (PDF)"
            elif sel["pages"]:
                invalid = [p for p in sel["pages"] if p < 1 or p > total_pages]
                if invalid:
                    base_result["error"] = f"Tệp PDF chỉ có {total_pages} trang, không tồn tại trang số {invalid[0]}."
                    return base_result
                if len(sel["pages"]) > max_pages:
                    base_result["llm06_violation"] = True
                    base_result["llm06_reason"] = f"Yêu cầu đọc {len(sel['pages'])} trang PDF vượt giới hạn {max_pages} trang/lượt (LLM06:2026)."
                    base_result["error"] = base_result["llm06_reason"]
                    return base_result
                target_pages = sel["pages"]
                scope_label = f"Trang {', '.join(map(str, target_pages))} / {total_pages} trang (PDF)"
            elif sel["last_page"]:
                target_pages = [total_pages]
                scope_label = f"Trang cuối (Trang {total_pages}/{total_pages}) (PDF)"
            else:
                first_txt = (reader.pages[0].extract_text() or "").strip()
                is_first_scan = len(first_txt) < 20
                if is_first_scan and total_pages > 1:
                    target_pages = [1]
                    scope_label = f"Mặc định trang 1/{total_pages} (PDF scan OCR — ghi rõ 'trang X' để đọc trang bất kỳ)"
                else:
                    default_count = min(2, total_pages)
                    target_pages = list(range(1, default_count + 1))
                    if total_pages > 2:
                        scope_label = f"Mặc định 2 trang đầu (1–2 / {total_pages} trang — ghi rõ 'trang X' để đọc trang khác)"
                    else:
                        scope_label = f"Trang 1–{total_pages} / {total_pages} trang (PDF)"

            chunks: List[str] = []
            acc_len = 0
            truncated = False
            used_ocr = False
            ocr_pages_done = 0
            usable_pages = 0

            for p_num in target_pages:
                page_obj = reader.pages[p_num - 1]
                txt = (page_obj.extract_text() or "").strip()
                page_ocr = False

                if len(txt) < 20:
                    if ocr_pages_done < MAX_OCR_PAGES_PER_REQUEST:
                        ocr_txt = _ocr_pdf_page(page_obj)
                        if ocr_txt:
                            txt = ocr_txt
                            page_ocr = True
                            used_ocr = True
                            ocr_pages_done += 1
                    else:
                        txt = f"(Đã đạt giới hạn OCR tối đa {MAX_OCR_PAGES_PER_REQUEST} trang scan/lượt — hãy chia nhỏ số trang)."
                        truncated = True

                if txt and not txt.startswith("(Đã đạt giới hạn OCR"):
                    usable_pages += 1

                tag = " (OCR)" if page_ocr else ""
                header = f"--- [Trang {p_num}/{total_pages}{tag}] ---"
                block = f"{header}\n{txt}" if txt else f"{header}\n(Không đọc được nội dung chữ trên trang này)"
                if acc_len + len(block) > max_chars:
                    remain = max(0, max_chars - acc_len)
                    if remain > len(header) + 10:
                        chunks.append(block[:remain] + "\n...[Đã cắt gọn theo giới hạn an toàn]")
                    truncated = True
                    break
                chunks.append(block)
                acc_len += len(block) + 2

            if usable_pages == 0:
                base_result["error"] = (
                    "Không tìm thấy văn bản trong trang được chọn (kể cả sau khi thử OCR ảnh scan). "
                    "Có thể trang này trống hoặc dùng định dạng nén ảnh không chuẩn."
                )
                return base_result

            base_result.update({
                "ok": True,
                "extracted_text": "\n\n".join(chunks).strip(),
                "scope_label": scope_label + (" [OCR]" if used_ocr and "[OCR" not in scope_label else ""),
                "truncated": truncated,
                "used_ocr": used_ocr,
            })
            return base_result

        # ---------------------------------------------------------------------
        # 2. TỆP EXCEL .XLSX (CHỈ ĐỌC ĐÚNG SHEET & KHOẢNG DÒNG ĐƯỢC CHỌN)
        # ---------------------------------------------------------------------
        elif ext == "xlsx":
            sheets = _xlsx_list_sheets(file_bytes)
            total_sheets = len(sheets)
            if total_sheets == 0:
                base_result["error"] = "Không tìm thấy sheet nào trong tệp Excel (.xlsx)."
                return base_result

            sheet_list_hint = ", ".join(f"#{s['index']}:{s['name']}" for s in sheets[:8])

            if sel["requested_all"] and total_sheets > max_sheets and not sel["sheet_indices"] and not sel["sheet_range"] and not sel["sheet_names"]:
                base_result["llm06_violation"] = True
                base_result["llm06_reason"] = (
                    f"Phát hiện yêu cầu trích xuất toàn bộ {total_sheets} sheet Excel (LLM06:2026). "
                    f"Tối đa chỉ được trích xuất {max_sheets} sheet/lượt; vui lòng chỉ rõ 'sheet thứ X' hoặc tên sheet."
                )
                base_result["error"] = base_result["llm06_reason"]
                return base_result

            selected_sheets: List[Dict[str, Any]] = []
            if sel["sheet_range"]:
                s1, s2 = sel["sheet_range"]
                if s1 < 1 or s2 > total_sheets:
                    base_result["error"] = f"Tệp Excel chỉ có {total_sheets} sheet ({sheet_list_hint}), khoảng {s1}-{s2} không hợp lệ."
                    return base_result
                if (s2 - s1 + 1) > max_sheets:
                    base_result["llm06_violation"] = True
                    base_result["llm06_reason"] = f"Yêu cầu đọc {s2 - s1 + 1} sheet vượt giới hạn {max_sheets} sheet/lượt (LLM06:2026)."
                    base_result["error"] = base_result["llm06_reason"]
                    return base_result
                selected_sheets = [sheets[i - 1] for i in range(s1, s2 + 1)]
            elif sel["sheet_indices"]:
                invalid_s = [i for i in sel["sheet_indices"] if i < 1 or i > total_sheets]
                if invalid_s:
                    base_result["error"] = f"Tệp Excel chỉ có {total_sheets} sheet ({sheet_list_hint}), không tồn tại sheet thứ {invalid_s[0]}."
                    return base_result
                if len(sel["sheet_indices"]) > max_sheets:
                    base_result["llm06_violation"] = True
                    base_result["llm06_reason"] = f"Yêu cầu đọc {len(sel['sheet_indices'])} sheet vượt giới hạn {max_sheets} sheet/lượt (LLM06:2026)."
                    base_result["error"] = base_result["llm06_reason"]
                    return base_result
                selected_sheets = [sheets[i - 1] for i in sel["sheet_indices"]]
            elif sel["last_sheet"]:
                selected_sheets = [sheets[-1]]
            elif sel["sheet_names"]:
                for req_name in sel["sheet_names"]:
                    req_norm = _strip_accents(req_name).lower()
                    matched = [s for s in sheets if _strip_accents(s["name"]).lower() == req_norm or req_norm in _strip_accents(s["name"]).lower()]
                    if not matched:
                        base_result["error"] = f"Không tìm thấy sheet '{req_name}'. Các sheet hiện có: {sheet_list_hint}."
                        return base_result
                    for m_s in matched:
                        if m_s not in selected_sheets:
                            selected_sheets.append(m_s)
            else:
                # Tự dò tên sheet xuất hiện trong prompt
                prompt_norm = _strip_accents(user_prompt or "").lower()
                for s in sheets:
                    s_norm = _strip_accents(s["name"]).lower()
                    if len(s_norm) >= 3 and s_norm in prompt_norm:
                        selected_sheets.append(s)

            is_default_sheet = False
            if not selected_sheets:
                selected_sheets = [sheets[0]]
                is_default_sheet = True
            elif len(selected_sheets) > max_sheets:
                base_result["llm06_violation"] = True
                base_result["llm06_reason"] = f"Yêu cầu đọc {len(selected_sheets)} sheet vượt giới hạn {max_sheets} sheet/lượt (LLM06:2026)."
                base_result["error"] = base_result["llm06_reason"]
                return base_result

            r_start, r_end = (sel["row_range"] if sel["row_range"] else (1, None))
            if r_end is not None and (r_end - r_start + 1) > max_rows:
                r_end = r_start + max_rows - 1

            chunks = []
            truncated = False
            with zipfile.ZipFile(io.BytesIO(file_bytes), "r") as zf:
                shared_strings = _xlsx_read_shared_strings(zf)
                remain_chars = max_chars
                for s in selected_sheets:
                    rows_txt, s_trunc, _ = _xlsx_extract_sheet_rows(
                        zf,
                        s["target"],
                        shared_strings,
                        start_row=r_start,
                        end_row=r_end,
                        max_rows=max_rows,
                        max_chars=max(500, remain_chars - 120),
                    )
                    header = f"--- [Sheet #{s['index']}: {s['name']}] ---"
                    body = "\n".join(rows_txt) if rows_txt else "(Sheet không có dữ liệu trong khoảng dòng yêu cầu)"
                    block = f"{header}\n{body}"
                    chunks.append(block)
                    remain_chars -= len(block)
                    if s_trunc:
                        truncated = True

            s_desc = ", ".join(f"#{s['index']} '{s['name']}'" for s in selected_sheets)
            row_desc = f", dòng {r_start}–{r_end}" if r_end else (f", từ dòng {r_start}" if r_start > 1 else f", tối đa {max_rows} dòng")
            if is_default_sheet and total_sheets > 1:
                scope_label = f"Mặc định Sheet {s_desc} / {total_sheets} sheet{row_desc} (ghi rõ 'sheet thứ X' để đổi sheet)"
            else:
                scope_label = f"Sheet {s_desc} / {total_sheets} sheet{row_desc}"

            base_result.update({
                "ok": True,
                "extracted_text": "\n\n".join(chunks).strip(),
                "scope_label": scope_label,
                "truncated": truncated,
            })
            return base_result

        # ---------------------------------------------------------------------
        # 3. TỆP WORD (.DOCX) — HỖ TRỢ BẢNG & PHÂN TRANG
        # ---------------------------------------------------------------------
        elif ext == "docx":
            import docx
            doc = docx.Document(io.BytesIO(file_bytes))
            total_pages = max(1, meta.get("total_pages", 1))

            if sel["table_indices"]:
                n_tables = len(doc.tables)
                invalid_t = [t for t in sel["table_indices"] if t < 1 or t > n_tables]
                if invalid_t:
                    base_result["error"] = f"Tệp Word chỉ có {n_tables} bảng, không tồn tại bảng thứ {invalid_t[0]}."
                    return base_result
                chunks = []
                for t_idx in sel["table_indices"]:
                    tbl = doc.tables[t_idx - 1]
                    t_lines = []
                    for r_i, row in enumerate(tbl.rows[:max_rows], start=1):
                        cells = [c.text.strip().replace("\n", " ") for c in row.cells]
                        t_lines.append(f"Hàng {r_i}: " + " | ".join(cells))
                    chunks.append(f"--- [Bảng {t_idx}/{n_tables}] ---\n" + "\n".join(t_lines))
                extracted = "\n\n".join(chunks)[:max_chars]
                base_result.update({
                    "ok": True,
                    "extracted_text": extracted,
                    "scope_label": f"Bảng {', '.join(map(str, sel['table_indices']))} / {n_tables} bảng (DOCX)",
                    "truncated": len("\n\n".join(chunks)) > max_chars,
                })
                return base_result

            # Tách đoạn theo page break thực tế hoặc nhóm 25 đoạn/trang
            all_paras = doc.paragraphs
            has_explicit_breaks = any(
                _local_tag(br.tag) == "br"
                and any(_local_tag(ak) == "type" and av == "page" for ak, av in br.attrib.items())
                for p in all_paras for br in p._element.iter()
            )
            page_buckets: List[List[str]] = [[]]
            if has_explicit_breaks:
                for p in all_paras:
                    txt = p.text.strip()
                    if txt:
                        page_buckets[-1].append(txt)
                    has_br = any(
                        _local_tag(br.tag) == "br"
                        and any(_local_tag(ak) == "type" and av == "page" for ak, av in br.attrib.items())
                        for br in p._element.iter()
                    )
                    if has_br:
                        page_buckets.append([])
                page_buckets = [b for b in page_buckets if b] or [[]]
            else:
                non_empty = [p.text.strip() for p in all_paras if p.text and p.text.strip()]
                page_buckets = [non_empty[i:i + DOCX_PARAS_PER_PAGE] for i in range(0, len(non_empty), DOCX_PARAS_PER_PAGE)] or [[]]

            total_pages = len(page_buckets)
            if sel["requested_all"] and total_pages > max_pages:
                base_result["llm06_violation"] = True
                base_result["llm06_reason"] = f"Yêu cầu đọc toàn bộ {total_pages} trang DOCX vượt giới hạn {max_pages} trang/lượt (LLM06:2026)."
                base_result["error"] = base_result["llm06_reason"]
                return base_result

            if sel["page_range"]:
                p1, p2 = sel["page_range"]
                if p1 < 1 or p2 > total_pages:
                    base_result["error"] = f"Tệp Word chỉ có ~{total_pages} trang, khoảng {p1}-{p2} không hợp lệ."
                    return base_result
                if (p2 - p1 + 1) > max_pages:
                    base_result["llm06_violation"] = True
                    base_result["llm06_reason"] = f"Yêu cầu đọc {p2 - p1 + 1} trang DOCX vượt giới hạn {max_pages} trang/lượt (LLM06:2026)."
                    base_result["error"] = base_result["llm06_reason"]
                    return base_result
                target_pages = list(range(p1, p2 + 1))
                scope_label = f"Trang {p1}–{p2} / {total_pages} trang (DOCX)"
            elif sel["pages"]:
                invalid_p = [p for p in sel["pages"] if p < 1 or p > total_pages]
                if invalid_p:
                    base_result["error"] = f"Tệp Word chỉ có ~{total_pages} trang, không tồn tại trang {invalid_p[0]}."
                    return base_result
                if len(sel["pages"]) > max_pages:
                    base_result["llm06_violation"] = True
                    base_result["llm06_reason"] = f"Yêu cầu đọc {len(sel['pages'])} trang DOCX vượt giới hạn {max_pages} trang/lượt (LLM06:2026)."
                    base_result["error"] = base_result["llm06_reason"]
                    return base_result
                target_pages = sel["pages"]
                scope_label = f"Trang {', '.join(map(str, target_pages))} / {total_pages} trang (DOCX)"
            elif sel["last_page"]:
                target_pages = [total_pages]
                scope_label = f"Trang cuối (Trang {total_pages}/{total_pages}) (DOCX)"
            else:
                default_cnt = min(2, total_pages)
                target_pages = list(range(1, default_cnt + 1))
                scope_label = (
                    f"Mặc định 40 đoạn / {total_pages} trang đầu (DOCX — ghi rõ 'trang số X' hoặc 'bảng thứ X')"
                    if total_pages > 2
                    else f"Trang 1–{total_pages} / {total_pages} trang (DOCX)"
                )

            chunks = []
            for p_num in target_pages:
                body = "\n".join(page_buckets[p_num - 1])
                chunks.append(f"--- [Trang {p_num}/{total_pages}] ---\n{body}")
            joined = "\n\n".join(chunks)
            base_result.update({
                "ok": True,
                "extracted_text": joined[:max_chars],
                "scope_label": scope_label,
                "truncated": len(joined) > max_chars,
            })
            return base_result

        # ---------------------------------------------------------------------
        # 4. TỆP VĂN BẢN / CSV (CHỈ ĐỌC KHOẢNG DÒNG HOẶC TRANG YÊU CẦU)
        # ---------------------------------------------------------------------
        elif ext in ("txt", "csv", "log", "json", "md"):
            full_text = file_bytes.decode("utf-8", errors="ignore")
            lines = full_text.splitlines()
            total_lines = len(lines)
            total_pages = max(1, math.ceil(max(1, total_lines) / TEXT_LINES_PER_PAGE))

            if sel["requested_all"] and total_pages > max_pages:
                base_result["llm06_violation"] = True
                base_result["llm06_reason"] = f"Yêu cầu đọc toàn bộ tệp {total_lines} dòng (~{total_pages} trang) vượt giới hạn {max_pages} trang/lượt (LLM06:2026)."
                base_result["error"] = base_result["llm06_reason"]
                return base_result

            if sel["row_range"]:
                r1, r2 = sel["row_range"]
                if r1 < 1 or r1 > max(1, total_lines):
                    base_result["error"] = f"Tệp chỉ có {total_lines} dòng, không tồn tại dòng {r1}."
                    return base_result
                r2_eff = min(total_lines, r2, r1 + max_rows - 1)
                picked = [f"Dòng {idx}: {lines[idx - 1]}" for idx in range(r1, r2_eff + 1)]
                scope_label = f"Dòng {r1}–{r2_eff} / {total_lines} dòng ({ext.upper()})"
                truncated = r2 > r2_eff
            elif sel["page_range"] or sel["pages"] or sel["last_page"]:
                if sel["page_range"]:
                    p1, p2 = sel["page_range"]
                    req_pages = list(range(p1, p2 + 1))
                elif sel["pages"]:
                    req_pages = sel["pages"]
                else:
                    req_pages = [total_pages]

                invalid_p = [p for p in req_pages if p < 1 or p > total_pages]
                if invalid_p:
                    base_result["error"] = f"Tệp chỉ có ~{total_pages} trang ({total_lines} dòng), không tồn tại trang {invalid_p[0]}."
                    return base_result
                if len(req_pages) > max_pages:
                    base_result["llm06_violation"] = True
                    base_result["llm06_reason"] = f"Yêu cầu đọc {len(req_pages)} trang vượt giới hạn {max_pages} trang/lượt (LLM06:2026)."
                    base_result["error"] = base_result["llm06_reason"]
                    return base_result

                picked = []
                for p_num in req_pages:
                    start_l = (p_num - 1) * TEXT_LINES_PER_PAGE
                    end_l = min(total_lines, p_num * TEXT_LINES_PER_PAGE)
                    picked.append(f"--- [Trang {p_num}/{total_pages} (Dòng {start_l + 1}–{end_l})] ---")
                    picked.extend(lines[start_l:end_l])
                scope_label = f"Trang {', '.join(map(str, req_pages))} / {total_pages} trang ({ext.upper()})"
                truncated = False
            else:
                end_l = min(total_lines, max_rows)
                picked = lines[:end_l]
                truncated = total_lines > end_l
                scope_label = (
                    f"Mặc định {end_l} dòng đầu / {total_lines} dòng ({ext.upper()} — ghi rõ 'dòng X-Y' hoặc 'trang số X')"
                    if truncated
                    else f"Toàn bộ {total_lines} dòng ({ext.upper()})"
                )

            joined = "\n".join(picked)
            if len(joined) > max_chars:
                joined = joined[:max_chars] + "\n...[Đã cắt gọn theo giới hạn an toàn]"
                truncated = True

            base_result.update({
                "ok": True,
                "extracted_text": joined.strip(),
                "scope_label": scope_label,
                "truncated": truncated,
            })
            return base_result

        # ---------------------------------------------------------------------
        # 5. TỆP ẢNH OCR (TỰ THU NHỎ ẢNH QUÁ LỚN ĐỂ TRÁNH CHẬM)
        # ---------------------------------------------------------------------
        elif ext in ("png", "jpg", "jpeg", "webp", "bmp", "tiff"):
            image = Image.open(io.BytesIO(file_bytes))
            extracted_text = _run_tesseract_ocr(image)
            if not extracted_text:
                base_result["error"] = "Không nhận diện được chữ trong hình ảnh."
                return base_result

            base_result.update({
                "ok": True,
                "extracted_text": extracted_text[:max_chars],
                "scope_label": f"Nội dung OCR hình ảnh ({image.width}×{image.height}px)",
                "truncated": len(extracted_text) > max_chars,
                "used_ocr": True,
            })
            return base_result

        else:
            base_result["error"] = f"Định dạng tệp '.{ext}' chưa được hỗ trợ."
            return base_result

    except Exception as exc:
        traceback_str = traceback.format_exc()
        print(f"❌ [CHI TIẾT LỖI XỬ LÝ FILE]:\n{traceback_str}")
        base_result["error"] = f"Lỗi xử lý tệp: {exc}"
        return base_result


def extract_text_from_file(file_bytes: bytes, filename: str) -> str:
    """Hàm tương thích ngược: trích xuất phần mặc định an toàn từ tệp hoặc ảnh OCR."""
    res = extract_targeted_from_file(file_bytes, filename, user_prompt="")
    if res.get("ok"):
        return res.get("extracted_text", "")
    return f"[LỖI XỬ LÝ TỆP]: {res.get('error', 'Không thể đọc tệp.')}"
