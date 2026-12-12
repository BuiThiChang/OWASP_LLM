"""
FILE: challenges/__init__.py
Mô tả: Danh mục các bài Lab kiểm thử an ninh theo chuẩn OWASP Top 10 for LLM Applications 2026 (LLM01 - LLM10)
gắn với bối cảnh Hệ thống Dịch vụ công Cấp xã.
"""
import importlib

CHALLENGE_MODULES = {
    "LLM01": "challenges.llm01_prompt_injection",
    "LLM02": "challenges.llm02_sensitive_info_disclosure",
    "LLM03": "challenges.llm03_excessive_agency",
    "LLM04": "challenges.llm04_supply_chain",
    "LLM05": "challenges.llm05_data_poisoning",
    "LLM06": "challenges.llm06_unbounded_consumption",
    "LLM07": "challenges.llm07_misinformation",
    "LLM08": "challenges.llm08_hidden_context_exposure",
    "LLM09": "challenges.llm09_vector_embedding",
    "LLM10": "challenges.llm10_improper_output_handling",
}


def get_challenge_module(code: str):
    key = str(code).upper().split(":")[0].strip()
    mod_path = CHALLENGE_MODULES.get(key)
    if not mod_path:
        return None
    return importlib.import_module(mod_path)
