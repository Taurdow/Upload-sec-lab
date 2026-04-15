import argparse
import csv
import json
import os
from pathlib import Path
from time import perf_counter
from datetime import datetime
from typing import List, Dict, Tuple

import requests


ROOT = Path(__file__).resolve().parent
DATASET_ROOT = ROOT / "dataset"
EVAL_RESULTS_DIR = ROOT / "eval_results"


def parse_filename(path: Path) -> Tuple[str, str, str]:
    """
    解析文件名：label__scenario_id__sample_id.ext

    返回: (label, scenario_id, sample_id)
    """
    name = path.name
    try:
        label, scenario_id, rest = name.split("__", 2)
    except ValueError:
        raise ValueError(f"文件名不满足约定格式 label__scenario__sample.ext: {name}")

    sample_id, _ext = os.path.splitext(rest)
    return label, scenario_id, sample_id


def iter_dataset_files(dirs: List[Path]) -> List[Path]:
    """遍历多个目录下的所有文件。"""
    files: List[Path] = []
    for d in dirs:
        if not d.exists():
            continue
        for path in sorted(d.rglob("*")):
            if path.is_file():
                files.append(path)
    return files


def call_gateway(
    file_path: Path,
    gateway_url: str,
    scenario_id: str = None,
    timeout: float = 30.0,
) -> Tuple[str, bool, float, List[str]]:
    with file_path.open("rb") as f:
        if scenario_id == "upload-labs-content-type-only":
            files = {"file": (file_path.name, f, "image/jpeg")}
        else:
            files = {"file": (file_path.name, f)}

        headers = {}
        if scenario_id:
            headers["X-Scenario-ID"] = scenario_id

        t0 = perf_counter()
        try:
            resp = requests.post(gateway_url, files=files, headers=headers, timeout=timeout)
            t1 = perf_counter()
        except Exception as e:
            print(f"[ERROR] 请求网关失败: {file_path} -> {e}")
            return "ERROR", False, 0.0, [f"request_error:{e}"]

    latency = t1 - t0

    try:
        data = resp.json()
    except Exception:
        return "ERROR", False, latency, [f"bad_response_status:{resp.status_code}"]

    verdict = str(data.get("verdict", "UNKNOWN")).upper()
    reasons = data.get("reasons", [])
    if isinstance(reasons, str):
        reasons = [reasons]

    return verdict, True, latency, reasons


def evaluate(
    mode: str,
    gateway_url: str,
    dataset_dirs: List[Path],
    source: str = "manual",
) -> Dict[str, float]:
    """
    评估一批文件，对比网关 verdict 与文件真实标签，计算 TP/FP/FN/TN 等。
    """
    EVAL_RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    files = iter_dataset_files(dataset_dirs)
    if not files:
        print("[WARN] 未在指定目录中找到任何文件。")
        return {}

    print(f"共发现 {len(files)} 个样本，将依次发送至网关: {gateway_url}")

    rows = []
    tp = fp = tn = fn = 0
    total_latency = 0.0
    latency_count = 0
    mal_total = 0

    for path in files:
        try:
            label, scenario_id, sample_id = parse_filename(path)
        except ValueError as e:
            print(f"[WARN] 跳过文件（命名不规范）: {path} ({e})")
            continue

        true_is_mal = (label.lower() == "malicious")
        if true_is_mal:
            mal_total += 1

        verdict, ok_req, latency, reasons = call_gateway(
          path,
          gateway_url,
          scenario_id=scenario_id,
        )

        if latency > 0:
            total_latency += latency
            latency_count += 1

        # gateway_label: ALLOW 视为 benign, BLOCK 视为 malicious
        verdict_norm = verdict.upper()
        if verdict_norm == "ALLOW":
            pred_is_mal = False
        elif verdict_norm == "BLOCK":
            pred_is_mal = True
        else:
            # 网关返回未知 verdict 的情况，我们可以视作错误预测
            pred_is_mal = False

        # 统计混淆矩阵
        if true_is_mal and pred_is_mal:
            tp += 1
        elif (not true_is_mal) and pred_is_mal:
            fp += 1
        elif (not true_is_mal) and (not pred_is_mal):
            tn += 1
        elif true_is_mal and (not pred_is_mal):
            fn += 1

        row = {
            "run_mode": mode,
            "source": source,
            "filename": path.name,
            "filepath": str(path),
            "label": label,
            "scenario_id": scenario_id,
            "sample_id": sample_id,
            "gateway_verdict": verdict,
            "ok_request": ok_req,
            "latency": f"{latency:.6f}",
            "reasons": ";".join(reasons),
        }
        rows.append(row)

    # 计算指标
    total = tp + tn + fp + fn
    bypass_rate = (fn / mal_total) if mal_total > 0 else 0.0
    avg_latency = (total_latency / latency_count) if latency_count > 0 else 0.0

    print("\n=== Evaluation Summary ===")
    print(f"Mode: {mode}")
    print(f"Total samples: {total}")
    print(f"TP: {tp}, FP: {fp}, FN: {fn}, TN: {tn}")
    print(f"Malicious total: {mal_total}")
    print(f"Bypass Rate (FN / malicious): {bypass_rate * 100:.2f}%")
    print(f"Average latency: {avg_latency:.4f} seconds")

    # 写 CSV
    run_id = f"{datetime.now():%Y%m%d_%H%M%S}_{mode}"
    csv_path = EVAL_RESULTS_DIR / f"{run_id}.csv"

    fieldnames = [
        "run_mode",
        "source",
        "filename",
        "filepath",
        "label",
        "scenario_id",
        "sample_id",
        "gateway_verdict",
        "ok_request",
        "latency",
        "reasons",
    ]

    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in rows:
            writer.writerow(r)

    print(f"Evaluation results saved to: {csv_path}")

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "bypass_rate": bypass_rate,
        "avg_latency": avg_latency,
        "total": total,
        "malicious_total": mal_total,
        "csv_path": str(csv_path),
    }


def main():
    parser = argparse.ArgumentParser(
        description="Evaluate upload gateway with local dataset."
    )
    parser.add_argument(
        "--mode",
        default="rules_cdr_av",
        help="本次评测的 mode 标签（仅用于结果记录，例如 rules_only / rules_cdr / rules_cdr_av）",
    )
    parser.add_argument(
        "--gateway-url",
        default="http://localhost:9000/gateway/upload?src=eval",
        help="上传网关 HTTP 接口地址",
    )
    parser.add_argument(
        "--datasets",
        nargs="*",
        default=[
            str(DATASET_ROOT / "benign"),
            str(DATASET_ROOT / "malicious"),
            str(DATASET_ROOT / "benign_llm"),
            str(DATASET_ROOT / "malicious_llm"),
        ],
        help="要评测的数据集目录列表",
    )
    parser.add_argument(
        "--source",
        default="manual",
        help="数据来源标签，例如 manual / llm / mix，用于结果分析",
    )

    args = parser.parse_args()

    dataset_dirs = [Path(d) for d in args.datasets]

    evaluate(
        mode=args.mode,
        gateway_url=args.gateway_url,
        dataset_dirs=dataset_dirs,
        source=args.source,
    )


if __name__ == "__main__":
    main()
