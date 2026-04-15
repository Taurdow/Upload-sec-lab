#!/usr/bin/env python3
# coding: utf-8
"""
defense_assistant.py

基于已有的 defense_card，为指定攻击场景提供：
- 摘要式防御建议输出
- 可选：结合 LLM 的“问答式建议”（识别攻击类型 + 给出合理建议）

用法示例：

    # 只看摘要
    python defense_assistant.py --scenario-id upload-labs-content-type-only

    # 带问题，让 LLM 给出更具体建议
    python defense_assistant.py --scenario-id upload-labs-content-type-only \
        --question "我现在只想做轻量级网关，先上哪两条规则最划算？"
"""

import argparse
from pathlib import Path
import textwrap

import requests
import yaml


DEFAULT_MODEL = "phi3:mini"
OLLAMA_API_BASE = "http://192.168.198.1:11434"


def load_yaml(path: Path):
    with path.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def call_ollama(prompt: str, model: str = DEFAULT_MODEL) -> str:
    url = f"{OLLAMA_API_BASE}/api/generate"
    payload = {
        "model": model,
        "prompt": prompt,
        "stream": False,
    }
    resp = requests.post(url, json=payload, timeout=600)
    resp.raise_for_status()
    data = resp.json()
    return data.get("response", "")


def print_summary(defense_card: dict):
    """从 defense_card YAML 里直接打印“攻击类型 + 建议摘要”"""
    scenario_id = defense_card.get("scenario_id", "<unknown>")
    attack_title = defense_card.get("attack_title", "<no title>")
    attack_summary = defense_card.get("attack_summary", "").strip()
    attack_type_tags = defense_card.get("attack_type_tags", [])
    defense_goals = defense_card.get("defense_goals", [])
    gateway_recs = defense_card.get("gateway_recommendations", [])
    risk_level = defense_card.get("risk_level", "unknown")

    print("=" * 80)
    print(f"场景 ID: {scenario_id}")
    print(f"攻击标题: {attack_title}")
    print(f"风险等级: {risk_level}")
    if attack_type_tags:
        print("攻击类型标签:", ", ".join(attack_type_tags))
    print("-" * 80)
    print("【攻击概要】")
    print(textwrap.indent(attack_summary, prefix="  "))
    print("-" * 80)
    print("【防御目标】")
    for g in defense_goals:
        print("  -", g)
    print("-" * 80)
    print("【网关关键规则建议】")
    for rec in gateway_recs:
        rid = rec.get("id", "<no-id>")
        desc = rec.get("description", "").strip()
        action = rec.get("action", "")
        risk = rec.get("false_positive_risk", "")
        print(f"  - 规则 {rid} ({action}, FP 风险: {risk})")
        print("    ", desc)
    print("=" * 80)


def build_qa_prompt(defense_card: dict, question: str) -> str:
    """
    构造一个带上下文的 prompt，让 LLM 在“已经知道这张防御卡”的前提下，
    以“识别攻击类型 + 给出合理建议”的模式回答问题。
    """
    scenario_id = defense_card.get("scenario_id", "<unknown>")
    attack_title = defense_card.get("attack_title", "<no title>")
    attack_summary = defense_card.get("attack_summary", "").strip()
    attack_type_tags = defense_card.get("attack_type_tags", [])
    defense_goals = defense_card.get("defense_goals", [])
    gateway_recs = defense_card.get("gateway_recommendations", [])
    risk_level = defense_card.get("risk_level", "unknown")

    card_yaml = yaml.safe_dump(defense_card, allow_unicode=True, sort_keys=False)

    base = textwrap.dedent(f"""
        你是一名“文件上传安全网关”的防御专家，当前我们讨论的攻击场景是：

        - scenario_id: {scenario_id}
        - attack_title: {attack_title}
        - risk_level: {risk_level}
        - attack_type_tags: {', '.join(attack_type_tags)}

        下面是针对该场景已经整理好的 defense_card（YAML）：

        ```yaml
        {card_yaml}
        ```

        请基于 defense_card 中的信息，用「先识别攻击类型，再给出 2~4 条可操作建议」的模式回答我的问题。
        回答格式要求：
        1. 先用 1 段话说明“这属于哪类攻击/风险，要防什么”；
        2. 然后用有序列表列出具体建议，每条建议尽量短但可落地；
        3. 如有取舍（比如性能 vs 安全），简单点出。

        我的具体问题是：
        {question}
    """)
    return base


def main():
    parser = argparse.ArgumentParser(
        description="基于 defense_card 的防御问答助手"
    )
    parser.add_argument(
        "--scenario-id",
        required=True,
        help="攻击场景 id，例如 upload-labs-content-type-only",
    )
    parser.add_argument(
        "--question",
        help="可选：向 LLM 提出的具体问题。不提供时只打印摘要，不调用 LLM。",
    )
    parser.add_argument(
        "--model",
        default=DEFAULT_MODEL,
        help=f"使用的本地 LLM 模型名（默认：{DEFAULT_MODEL}）",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[1]
    defense_cards_dir = repo_root / "kb" / "defense_cards"
    defense_card_path = defense_cards_dir / f"{args.scenario_id}-defense.yaml"

    if not defense_card_path.exists():
        raise FileNotFoundError(f"防御卡不存在：{defense_card_path}")

    defense_card = load_yaml(defense_card_path)

    # 先打印本地摘要（不依赖 LLM）
    print_summary(defense_card)

    if not args.question:
        return

    print("\n[*] 调用 LLM 进行问答，问题是：", args.question)
    prompt = build_qa_prompt(defense_card, args.question)
    answer = call_ollama(prompt, model=args.model)

    print("\n【LLM 建议】")
    print(answer.strip())
    print("\n(完)")


if __name__ == "__main__":
    main()
