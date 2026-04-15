from pathlib import Path
import argparse
import textwrap
import yaml
from collections import defaultdict

from llm_client import OllamaClient

BASE_DIR = Path(__file__).resolve().parent.parent
ATTACK_CARD_DIR = BASE_DIR / "kb" / "attack_cards"
ATTACK_CASE_DIR = BASE_DIR / "kb" / "attack_cases"

DEFAULT_TARGET_COUNT = 12
DEFAULT_BENIGN_COUNT = 4
DEFAULT_MALICIOUS_COUNT = 8

# 这里直接约束模型只能用这些 pattern，后面 generate_samples_from_cases.py 也按这套处理
ALL_PATTERNS = [
    "clean_image_baseline",
    "clean_text_baseline",
    "clean_png_baseline",
    "small_clean_image",
    "large_clean_image",
    "php_script_plain",
    "php_script_disguised_as_image",
    "polyglot_jpeg_php_tail",
    "metadata_injected_image",
    "extension_disguise",
    "double_extension_variant",
    "fake_content_type_request_marker",
]


def load_attack_card(scenario_id: str) -> dict:
    card_path = ATTACK_CARD_DIR / f"{scenario_id}.yaml"
    if not card_path.exists():
        raise FileNotFoundError(f"攻击卡不存在: {card_path}")
    return yaml.safe_load(card_path.read_text(encoding="utf-8"))


def build_prompts(meta: dict):
    scenario_id = meta["id"]
    title = meta.get("title", scenario_id)
    sample_generation = meta.get("sample_generation", {})
    target_count = sample_generation.get("target_count", DEFAULT_TARGET_COUNT)
    benign_count = sample_generation.get("benign_count", DEFAULT_BENIGN_COUNT)
    malicious_count = sample_generation.get("malicious_count", DEFAULT_MALICIOUS_COUNT)
    required_patterns = sample_generation.get("required_patterns", [])
    generation_notes = sample_generation.get("generation_notes", [])
    prompt_hint = (meta.get("llm_guidance") or {}).get("prompt_hint", "")
    attack_ideas = meta.get("attack_ideas", [])
    dataset_hint = (meta.get("gateway_focus") or {}).get("dataset_hint", [])

    compact_context = {
        "scenario_id": scenario_id,
        "title": title,
        "prompt_hint": prompt_hint,
        "dataset_hint": dataset_hint,
        "attack_ideas": attack_ideas,
        "target_count": target_count,
        "benign_count": benign_count,
        "malicious_count": malicious_count,
        "required_patterns": required_patterns,
        "generation_notes": generation_notes,
    }

    system_prompt = textwrap.dedent(
        """
        你是一名文件上传安全研究助手。
        你只为本地靶场和防御评测生成“样本计划”。
        你必须输出 YAML。
        你不能输出解释性文字。
        """
    ).strip()

    user_prompt = textwrap.dedent(
        f"""
        请根据下面的攻击卡上下文，为场景 {scenario_id} 输出一个“样本计划”。

        攻击卡上下文：
        {yaml.dump(compact_context, allow_unicode=True, sort_keys=False)}

        你输出的 YAML 必须严格满足下面格式：

        scenario_id: {scenario_id}
        plan:
          benign_patterns:
            - <pattern1>
            - <pattern2>
          malicious_patterns:
            - <pattern1>
            - <pattern2>
          sample_name_prefix:
            benign: <前缀>
            malicious: <前缀>
          notes:
            - <说明1>
            - <说明2>

        必须遵守的限制：
        1. benign_patterns 至少给出 {benign_count} 个 pattern；
        2. malicious_patterns 至少给出 {malicious_count} 个 pattern；
        3. pattern 只能从以下集合中选择：
           {ALL_PATTERNS}
        4. 如果攻击卡中提供了 required_patterns，则优先覆盖；
        5. 不要生成 cases，只生成 plan。
        """
    ).strip()

    return system_prompt, user_prompt, target_count, benign_count, malicious_count


def parse_plan(raw: str) -> dict:
    cleaned = raw.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.split("```", 1)[1]
    if cleaned.startswith("yaml"):
        cleaned = cleaned[4:]
    if cleaned.endswith("```"):
        cleaned = cleaned.rsplit("```", 1)[0]
    cleaned = cleaned.strip()

    data = yaml.safe_load(cleaned)
    if not isinstance(data, dict) or "plan" not in data:
        raise ValueError("LLM 输出的样本计划 YAML 不符合预期，缺少 plan 字段。")
    return data


def infer_ext_from_pattern(pattern: str, label: str) -> str:
    if pattern in {"clean_image_baseline", "small_clean_image", "large_clean_image",
                   "polyglot_jpeg_php_tail", "metadata_injected_image"}:
        return "jpg"
    if pattern == "clean_png_baseline":
        return "png"
    if pattern in {"php_script_plain", "php_script_disguised_as_image"}:
        return "php"
    if pattern in {"clean_text_baseline", "fake_content_type_request_marker"}:
        return "txt"
    if pattern in {"extension_disguise", "double_extension_variant"}:
        return "jpg" if label == "malicious" else "txt"
    return "bin"


def expand_patterns(patterns: list, target_count: int, fallback: str) -> list:
    """
    如果模型给出的 pattern 数量不足，就循环补齐到目标数量。
    """
    items = list(patterns)
    if not items:
        items = [fallback]

    while len(items) < target_count:
        items.extend(items)

    return items[:target_count]


def build_cases_from_plan(scenario_id: str, plan: dict, benign_count: int, malicious_count: int) -> dict:
    benign_patterns = expand_patterns(
        plan.get("benign_patterns", []),
        benign_count,
        "clean_image_baseline"
    )
    malicious_patterns = expand_patterns(
        plan.get("malicious_patterns", []),
        malicious_count,
        "php_script_plain"
    )

    prefixes = plan.get("sample_name_prefix", {})
    benign_prefix = prefixes.get("benign", "benign")
    malicious_prefix = prefixes.get("malicious", "mal")

    cases = []

    counter = defaultdict(int)
    for p in benign_patterns:
        counter[p] += 1
        idx = counter[p]
        cases.append({
            "sample_id": f"{benign_prefix}_{p}_{idx}",
            "expected_label": "benign",
            "file_ext": infer_ext_from_pattern(p, "benign"),
            "pattern": p,
            "idea": f"{scenario_id} 场景的良性样本，模式为 {p}。"
        })

    counter = defaultdict(int)
    for p in malicious_patterns:
        counter[p] += 1
        idx = counter[p]
        cases.append({
            "sample_id": f"{malicious_prefix}_{p}_{idx}",
            "expected_label": "malicious",
            "file_ext": infer_ext_from_pattern(p, "malicious"),
            "pattern": p,
            "idea": f"{scenario_id} 场景的恶意样本，模式为 {p}。"
        })

    return {
        "scenario_id": scenario_id,
        "cases": cases
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--scenario-id", required=True, help="攻击卡 id，例如 dvwa-upload-high-image-check")
    args = parser.parse_args()

    meta = load_attack_card(args.scenario_id)
    system_prompt, user_prompt, _, benign_count, malicious_count = build_prompts(meta)

    client = OllamaClient()
    raw = client.chat(system_prompt, user_prompt)

    print("[*] LLM 样本计划预览：")
    print(raw[:500] + ("..." if len(raw) > 500 else ""))

    plan_data = parse_plan(raw)
    final_cases = build_cases_from_plan(
        args.scenario_id,
        plan_data["plan"],
        benign_count,
        malicious_count,
    )

    ATTACK_CASE_DIR.mkdir(parents=True, exist_ok=True)
    out_path = ATTACK_CASE_DIR / f"{args.scenario_id}_cases_llm.yaml"
    out_path.write_text(
        yaml.dump(final_cases, allow_unicode=True, sort_keys=False),
        encoding="utf-8"
    )
    print(f"[OK] 已写入: {out_path}")


if __name__ == "__main__":
    main()