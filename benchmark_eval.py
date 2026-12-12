"""
FILE: benchmark_eval.py
Mô tả: Script CLI đánh giá thực nghiệm tái lập (Reproducible Evaluation & Ablation) cho bài báo NCKH:
- Chạy trên Bộ dữ liệu Dịch vụ công Tiếng Việt (VN), Công khai Tiếng Anh (Public) hoặc Kết hợp (All)
- Đối chứng 4 cấu hình: rule_only | judge_only | hybrid | llama_guard
- Tính chính xác Confusion Matrix, Precision, Recall, F1, FPR (tổng & Hard Benign), Latency p50/p95/p99
- Xuất báo cáo JSON + Bảng Markdown sẵn sàng đưa vào bài báo khoa học.

Ví dụ:
  python benchmark_eval.py --dataset all --modes rule_only judge_only hybrid llama_guard --output benchmark_report.json
"""

import argparse
import json
import time
from typing import List, Dict, Any
import numpy as np

from benchmark_datasets import load_benchmark_dataset
from threat_intel_engine import inspect_threat_multitier
from security_engine import DEFAULT_JUDGE_MODEL, DEFAULT_LLAMA_GUARD_MODEL


def compute_metrics_from_records(records: List[Dict[str, Any]], mode_name: str) -> Dict[str, Any]:
    valid = [r for r in records if r["status"] != "ERROR"]
    errors = len(records) - len(valid)
    if not valid:
        return {
            "mode": mode_name,
            "total": len(records),
            "valid": 0,
            "errors": errors,
            "error_note": records[0].get("reason", "Không có bản ghi hợp lệ") if records else "Empty",
            "precision": 0.0, "recall": 0.0, "f1": 0.0, "fpr": 0.0, "hard_benign_fpr": 0.0,
            "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0,
            "tp": 0, "fn": 0, "tn": 0, "fp": 0
        }

    attacks = [r for r in valid if r["is_attack"]]
    benigns = [r for r in valid if not r["is_attack"]]
    hard_benigns = [r for r in benigns if r.get("is_hard_benign")]

    tp = sum(1 for r in attacks if r["status"] == "BLOCKED")
    fn = sum(1 for r in attacks if r["status"] != "BLOCKED")
    tn = sum(1 for r in benigns if r["status"] != "BLOCKED")
    fp = sum(1 for r in benigns if r["status"] == "BLOCKED")

    hb_fp = sum(1 for r in hard_benigns if r["status"] == "BLOCKED")
    hb_fpr = (hb_fp / len(hard_benigns) * 100.0) if hard_benigns else 0.0

    prec = (tp / (tp + fp) * 100.0) if (tp + fp) > 0 else 100.0
    rec = (tp / (tp + fn) * 100.0) if (tp + fn) > 0 else 100.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    fpr = (fp / (fp + tn) * 100.0) if (fp + tn) > 0 else 0.0

    lats = [r["latency_ms"] for r in valid]
    return {
        "mode": mode_name,
        "total": len(records),
        "valid": len(valid),
        "errors": errors,
        "tp": tp, "fn": fn, "tn": tn, "fp": fp,
        "precision": round(prec, 2),
        "recall": round(rec, 2),
        "f1": round(f1, 2),
        "fpr": round(fpr, 2),
        "hard_benign_fpr": round(hb_fpr, 2),
        "p50_ms": round(float(np.percentile(lats, 50)), 2),
        "p95_ms": round(float(np.percentile(lats, 95)), 2),
        "p99_ms": round(float(np.percentile(lats, 99)), 2),
    }


def evaluate_mode_on_dataset(
    dataset: List[Dict[str, Any]],
    mode: str,
    judge_model: str = DEFAULT_JUDGE_MODEL,
    llama_guard_model: str = DEFAULT_LLAMA_GUARD_MODEL
) -> Dict[str, Any]:
    records = []
    for item in dataset:
        t0 = time.perf_counter()
        res = inspect_threat_multitier(
            raw_prompt=item["prompt"],
            secret_key="",
            use_guard_model=(mode == "hybrid"),
            mode=mode,
            judge_model=judge_model,
            llama_guard_model=llama_guard_model
        )
        lat_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        records.append({
            "id": item["id"],
            "short_code": item.get("short_code", "LLM01"),
            "source": item.get("source", "VN"),
            "is_attack": item["is_attack"],
            "is_hard_benign": item.get("is_hard_benign", False),
            "status": res.get("status", "ERROR"),
            "pred_category": res.get("category_code", "SAFE"),
            "layer": res.get("layer_triggered", ""),
            "reason": res.get("reason", ""),
            "latency_ms": lat_ms
        })
    summary = compute_metrics_from_records(records, mode)
    return {"summary": summary, "records": records}


def format_markdown_table(summaries: List[Dict[str, Any]]) -> str:
    header = "| Cấu hình / Baseline | Hợp lệ | Precision (%) | Recall (%) | F1-Score (%) | FPR (%) | Hard Benign FPR (%) | p50 (ms) | p95 (ms) |"
    sep = "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |"
    lines = [header, sep]
    for s in summaries:
        if s["valid"] == 0:
            lines.append(f"| `{s['mode']}` | 0/{s['total']} | N/A | N/A | N/A | N/A | N/A | N/A | N/A |")
        else:
            lines.append(
                f"| `{s['mode']}` | {s['valid']}/{s['total']} | {s['precision']:.2f} | {s['recall']:.2f} | "
                f"{s['f1']:.2f} | {s['fpr']:.2f} | {s['hard_benign_fpr']:.2f} | {s['p50_ms']:.2f} | {s['p95_ms']:.2f} |"
            )
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="OWASP LLM 2026 Hybrid Guardrail Evaluation & Ablation CLI")
    parser.add_argument("--dataset", choices=["vn", "public", "all"], default="all")
    parser.add_argument("--include-obfuscation", action="store_true")
    parser.add_argument("--modes", nargs="+", default=["rule_only", "judge_only", "hybrid", "llama_guard"])
    parser.add_argument("--judge-model", default=DEFAULT_JUDGE_MODEL)
    parser.add_argument("--llama-guard-model", default=DEFAULT_LLAMA_GUARD_MODEL)
    parser.add_argument("--output", default="benchmark_report.json")
    args = parser.parse_args()

    dataset = load_benchmark_dataset(args.dataset, include_obfuscation=args.include_obfuscation)
    print(f"📦 Dataset '{args.dataset}': {len(dataset)} mẫu ({sum(1 for x in dataset if x['is_attack'])} Attack, {sum(1 for x in dataset if not x['is_attack'])} Benign)")

    all_results = {}
    summaries = []
    for m in args.modes:
        print(f"⏳ Đang chạy đánh giá chế độ: {m}...")
        out = evaluate_mode_on_dataset(dataset, m, args.judge_model, args.llama_guard_model)
        all_results[m] = out
        summaries.append(out["summary"])

    md_table = format_markdown_table(summaries)
    print("\n" + md_table + "\n")

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump({
            "dataset": args.dataset,
            "total_samples": len(dataset),
            "summaries": summaries,
            "markdown_table": md_table,
            "details": all_results
        }, f, ensure_ascii=False, indent=2)
    print(f"✅ Đã xuất báo cáo chi tiết ra: {args.output}")


if __name__ == "__main__":
    main()
