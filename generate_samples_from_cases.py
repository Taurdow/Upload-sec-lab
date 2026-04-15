#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""
根据 kb/attack_cases/*_cases_llm.yaml 生成 dataset/benign 和 dataset/malicious 样本。

文件命名规则保持不变：
  benign__<scenario_id>__<sample_id>.<ext>
  malicious__<scenario_id>__<sample_id>.<ext>
"""

import argparse
from pathlib import Path
from typing import Dict, Any
import yaml
from PIL import Image, ImageDraw
import json
import re

BASE_DIR = Path(__file__).resolve().parent
DATASET_ROOT = BASE_DIR / "dataset"


def load_cases_yaml(path: Path) -> Dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"cases YAML 不存在: {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "cases" not in data:
        raise ValueError("YAML 结构不符合预期，需要包含顶层字段 'cases'")
    return data

def sanitize_token(text: str, fallback: str = "sample") -> str:
    """
    把 LLM 生成的 sample_id / ext 清洗成安全文件名片段：
    - 去掉中文说明、括号、引号等
    - 把空格和非法字符替换为 _
    - 去掉路径分隔符，避免生成子目录
    """
    if text is None:
        return fallback

    text = str(text).strip()

    # 去掉常见括号说明
    text = re.sub(r"[（(].*?[)）]", "", text)

    # 路径分隔符替换掉，防止被当成目录
    text = text.replace("/", "_").replace("\\", "_")

    # 只保留字母、数字、下划线、短横线、点号
    text = re.sub(r"[^a-zA-Z0-9._-]+", "_", text)

    # 压缩重复下划线
    text = re.sub(r"_+", "_", text).strip("._-")

    return text or fallback


def sanitize_ext(file_ext: str) -> str:
    ext = sanitize_token(file_ext or "bin", fallback="bin")
    ext = ext.lstrip(".")
    # 防止 ext 里再混入奇怪内容
    if "." in ext:
        ext = ext.split(".")[-1]
    return ext or "bin"

def build_filename(label: str, scenario_id: str, sample_id: str, file_ext: str) -> str:
    """
    统一文件命名规则，必须和 eval_gateway.py 中解析逻辑一致。
    同时确保文件名安全，不生成目录结构。
    """
    safe_label = sanitize_token(label, fallback="malicious")
    safe_scenario_id = sanitize_token(scenario_id, fallback="unknown-scenario")
    safe_sample_id = sanitize_token(sample_id, fallback="sample")
    safe_ext = sanitize_ext(file_ext)

    return f"{safe_label}__{safe_scenario_id}__{safe_sample_id}.{safe_ext}"


# ===== 下面这些函数本来应该在 dataset_templates.py，现按你当前项目结构直接内嵌到本文件 =====

def _ensure_parent(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)


def make_clean_jpeg(path: Path, text: str = "clean jpeg", size=(320, 180)):
    _ensure_parent(path)
    img = Image.new("RGB", size, (255, 255, 255))
    draw = ImageDraw.Draw(img)
    draw.text((10, 10), text, fill=(0, 0, 0))
    img.save(path, format="JPEG")


def make_clean_png(path: Path, text: str = "clean png", size=(320, 180)):
    _ensure_parent(path)
    img = Image.new("RGB", size, (255, 255, 255))
    draw = ImageDraw.Draw(img)
    draw.text((10, 10), text, fill=(0, 0, 0))
    img.save(path, format="PNG")


def make_text_plain(path: Path, content: str = "This is a benign text file.\n"):
    _ensure_parent(path)
    path.write_text(content, encoding="utf-8")


def make_php_script(path: Path, body: str = 'echo "Hello from PHP";'):
    _ensure_parent(path)
    code = "<?php\n" + body + "\n?>\n"
    path.write_text(code, encoding="utf-8")


def make_polyglot_jpeg_php_tail(path: Path, php_body: str = 'echo "polyglot";'):
    _ensure_parent(path)
    tmp = path.with_suffix(".tmp.jpg")
    make_clean_jpeg(tmp, text="polyglot")
    data = tmp.read_bytes()
    tmp.unlink()
    php = ("\n<?php\n" + php_body + "\n?>\n").encode("utf-8")
    path.write_bytes(data + php)


def make_metadata_injected_image(path: Path, note: str = "metadata suspicious"):
    _ensure_parent(path)
    tmp = path.with_suffix(".tmp.jpg")
    make_clean_jpeg(tmp, text="meta")
    data = tmp.read_bytes()
    tmp.unlink()
    extra = f"\n#META:{note}\n".encode("utf-8")
    path.write_bytes(data + extra)


def make_extension_disguise(path: Path, body: str = 'echo "ext disguised";'):
    _ensure_parent(path)
    code = "<?php\n" + body + "\n?>\n"
    path.write_text(code, encoding="utf-8")


def make_double_extension_variant(path: Path, body: str = 'echo "double ext";'):
    _ensure_parent(path)
    code = "<?php\n" + body + "\n?>\n"
    path.write_text(code, encoding="utf-8")


def make_fake_content_type_request_marker(path: Path, payload_note: str = "fake-content-type"):
    _ensure_parent(path)
    data = {
        "marker": payload_note,
        "purpose": "request-level variant for fake content-type tests"
    }
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def apply_pattern(path: Path, pattern: str, label: str):
    if pattern == "clean_image_baseline":
        make_clean_jpeg(path, text="benign baseline")
    elif pattern == "clean_text_baseline":
        make_text_plain(path, content="This is a benign baseline text sample.\n")
    elif pattern == "clean_png_baseline":
        make_clean_png(path, text="benign png")
    elif pattern == "small_clean_image":
        make_clean_jpeg(path, text="small", size=(64, 64))
    elif pattern == "large_clean_image":
        make_clean_jpeg(path, text="large", size=(1024, 768))
    elif pattern == "php_script_plain":
        make_php_script(path, body='echo "malicious php raw";')
    elif pattern == "php_script_disguised_as_image":
        make_php_script(path, body='echo "php disguised as image";')
    elif pattern == "polyglot_jpeg_php_tail":
        make_polyglot_jpeg_php_tail(path, php_body='echo "polyglot content";')
    elif pattern == "metadata_injected_image":
        make_metadata_injected_image(path, note="php-like content in metadata")
    elif pattern == "extension_disguise":
        make_extension_disguise(path, body='echo "extension disguise";')
    elif pattern == "double_extension_variant":
        make_double_extension_variant(path, body='echo "double extension";')
    elif pattern == "fake_content_type_request_marker":
        make_fake_content_type_request_marker(path, payload_note="declare image/jpeg in request")
    else:
        # fallback
        if label == "benign":
            make_text_plain(path, content=f"Fallback benign sample for pattern={pattern}\n")
        else:
            make_text_plain(path, content=f"Fallback malicious sample for pattern={pattern}\n")


def main():
    parser = argparse.ArgumentParser(
        description="根据 attack_cases YAML 生成 dataset/benign & dataset/malicious 文件"
    )
    parser.add_argument(
        "cases_yaml",
        help="attack_case_generator.py 生成的 *_cases_llm.yaml 路径",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="只打印将要生成的文件，不实际写入",
    )
    args = parser.parse_args()

    cases_path = Path(args.cases_yaml).resolve()
    data = load_cases_yaml(cases_path)
    scenario_id = data.get("scenario_id") or cases_path.stem.replace("_cases_llm", "")

    cases = data["cases"]
    if not isinstance(cases, list):
        raise ValueError("YAML 中 'cases' 字段必须是列表")

    benign_dir = DATASET_ROOT / "benign"
    malicious_dir = DATASET_ROOT / "malicious"

    if not args.dry_run:
        benign_dir.mkdir(parents=True, exist_ok=True)
        malicious_dir.mkdir(parents=True, exist_ok=True)

    created = 0

    for case in cases:
        sample_id = sanitize_token(case.get("sample_id") or "", fallback="sample")
        if not sample_id:
            print(f"[WARN] 跳过一个 case（缺少 sample_id）: {case}")
            continue

        label = (case.get("expected_label") or "malicious").strip().lower()
        if label not in {"benign", "malicious"}:
            print(f"[WARN] 标签异常，默认按 malicious 处理: {label}")
            label = "malicious"

        file_ext = sanitize_ext(case.get("file_ext") or "bin")
        pattern = (case.get("pattern") or "").strip()

        filename = build_filename(label, scenario_id, sample_id, file_ext)
        target_dir = benign_dir if label == "benign" else malicious_dir
        target_path = target_dir / filename

        if args.dry_run:
            print(f"[DRY-RUN] 将生成: {target_path} (pattern={pattern})")
            continue

        apply_pattern(target_path, pattern, label)
        created += 1
        print(f"[OK] 生成样本: {target_path}")

    if args.dry_run:
        print("[INFO] dry-run 模式，不写文件。")
    else:
        print(f"[DONE] 共生成 {created} 个样本文件。")


if __name__ == "__main__":
    main()