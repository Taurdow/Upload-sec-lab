#!/usr/bin/env python3
# coding: utf-8
"""
defense_case_generator.py

根据攻击侧 attack_card + attack_cases，为每个场景生成一张防御卡 defense_card，
输出到 kb/defense_cards/{scenario_id}-defense.yaml。

用法示例：
    cd ~/upload-sec-lab/llm-tools
    python defense_case_generator.py --scenario-id upload-labs-content-type-only
"""

import argparse
import textwrap
from pathlib import Path

import requests
import yaml


# ======== 基础配置（按需修改） ========

DEFAULT_MODEL = "phi3:mini"
OLLAMA_API_BASE = "http://192.168.198.1:11434"


# ======== 工具函数 ========

def load_yaml(path: Path):
    with path.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def dump_yaml(data, path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        yaml.safe_dump(
            data,
            f,
            allow_unicode=True,
            sort_keys=False,
            width=120,
        )


def call_ollama(prompt: str, model: str = DEFAULT_MODEL) -> str:
    """调用本地 Ollama 生成一次完整响应（非流式）"""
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


def parse_llm_yaml(raw: str) -> dict:
    """
    从 LLM 输出中尽量提取一个合法的 YAML 文档，返回为 dict。
    这个版本容忍 LLM 带 ```yaml``` 包裹、多余说明文字等。
    """
    text = raw.strip()

    # 1) 有 ```yaml``` 代码块时优先取其中内容
    import re
    m = re.search(r"```(?:yaml)?\s*(.*?)```", text, re.S | re.I)
    if m:
        candidate = m.group(1)
    else:
        # 2) 从第一个 scenario_id: 开始截取，避免前置废话
        idx = text.find("scenario_id:")
        candidate = text[idx:] if idx != -1 else text

    # 3) 行级清洗
    lines = []
    for line in candidate.splitlines():
        s = line.strip()
        if not s:
            continue
        # 去掉纯 '---' / '...' 行
        if s in ("---", "..."):
            continue
        # 去掉明显不像 YAML 的顶格说明文字
        if (":" not in line) and (not line.startswith(("-", " ", "\t"))):
            continue
        # tab → 空格
        line = line.replace("\t", "    ")
        lines.append(line.rstrip())

    cleaned = "\n".join(lines)

    try:
        docs = list(yaml.safe_load_all(cleaned))
    except yaml.YAMLError:
        print("=== 清洗后的 YAML 无法解析，内容如下 ===")
        print(cleaned)
        raise

    if not docs:
        raise ValueError("LLM 输出中没有找到任何 YAML 文档")

    if len(docs) > 1:
        print("[!] 注意：LLM 输出了多个 YAML 文档，只使用第一个。")

    return docs[0]


# ======== Prompt 构造 ========

DEFENSE_YAML_SCHEMA_HINT = textwrap.dedent("""
    你是 Web 文件上传安全网关的防御设计专家。

    现在给你一个攻击场景 attack_card（YAML 格式），以及针对该场景自动生成的攻击样本 attack_cases（同样是 YAML），
    请你综合这些信息，输出一张“防御卡 defense_card”，用于指导上传网关配置规则和后续前端仪表盘设计。

    请严格输出一个 YAML 文档，字段结构如下（不要带额外解释）：

    scenario_id: <与 attack_card.id 相同>
    attack_title: <复用 attack_card.title>
    attack_summary: |-
      用 2~3 段话总结攻击思路和关键风险点。

    attack_type_tags:
      - <例如 content_type_spoofing>
      - <例如 webshell>
      ...

    defense_goals:
      - <高层防御目标 1>
      - <高层防御目标 2>
      ...

    gateway_recommendations:
      - id: <规则短名，例如 ct-magic-mismatch-block>
        description: <一句话说明这条规则要做什么>
        when_to_trigger:
          - <触发条件 1，人类可读描述>
          - <触发条件 2>
        action: <BLOCK | ALLOW | ALLOW_WITH_WARNING>
        log_as: <security_event | anomaly | debug>
        false_positive_risk: <low | medium | high>
        notes:
          - <附加说明 1>
          - <附加说明 2>
      - id: ...
        ...

    engine_recommendations:
      clamav:
        enabled: <true/false>
        policy: |-
          简要说明哪些类型的文件必须经过 ClamAV 扫描，命中如何处理。
      cdr:
        enabled: <true/false>
        targets:
          - <需要 CDR 的 MIME 前缀，例如 image/*>
        policy: |-
          简要说明解码-重编码策略。

    logging_and_metrics:
      log_fields:
        - scenario_id
        - decision
        - reason
        - http_content_type
        - actual_mime
        - client_ip
        - file_size
      metrics:
        - name: <指标英文名，例如 ct_mismatch_block_rate>
          description: <中文解释>
          formula: <如何计算，便于后端实现>
          unit: <ratio | count | ms 等>
        - name: ...
          ...

    dashboard_hints:
      - <建议用什么图表展示哪些指标，中文描述即可>
      - <例如：“用折线图展示 ct_mismatch_block_rate 随时间变化”>

    llm_notes: |-
      面向安全工程师的补充建议，可以包含可能的误报场景、落地风险、未来改进方向等。

    risk_level: <lab_only | low | medium | high | critical>
    tags:
      - defense
      - <沿用 attack_card.tags>
      ...
""")


def build_prompt(attack_card: dict, attack_cases: dict | None) -> str:
    card_yaml = yaml.safe_dump(attack_card, allow_unicode=True, sort_keys=False)
    cases_yaml = yaml.safe_dump(
        attack_cases, allow_unicode=True, sort_keys=False
    ) if attack_cases else "# （暂无 attack_cases，只有 attack_card）"

    prompt = []
    prompt.append(DEFENSE_YAML_SCHEMA_HINT)
    prompt.append("\n下面是 attack_card：\n```yaml")
    prompt.append(card_yaml)
    prompt.append("```\n")

    prompt.append("下面是 attack_cases（如存在）：\n```yaml\n")
    prompt.append(cases_yaml)
    prompt.append("```\n")

    prompt.append("请根据以上信息，输出一份完整的 defense_card YAML：")

    return "\n".join(prompt)


# ======== 主流程 ========

def main():
    parser = argparse.ArgumentParser(
        description="根据 attack_card & attack_cases 生成防御卡 defense_card"
    )
    parser.add_argument(
        "--scenario-id",
        required=True,
        help="攻击场景 id，例如 upload-labs-content-type-only",
    )
    parser.add_argument(
        "--model",
        default=DEFAULT_MODEL,
        help=f"使用的本地 LLM 模型名（默认：{DEFAULT_MODEL}）",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="如果目标 defense_card 已存在，是否覆盖",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[1]
    kb_dir = repo_root / "kb"
    attack_cards_dir = kb_dir / "attack_cards"
    attack_cases_dir = kb_dir / "attack_cases"
    defense_cards_dir = kb_dir / "defense_cards"

    scenario_id = args.scenario_id

    attack_card_path = attack_cards_dir / f"{scenario_id}.yaml"
    attack_cases_path = attack_cases_dir / f"{scenario_id}.yaml"
    defense_card_path = defense_cards_dir / f"{scenario_id}-defense.yaml"

    if not attack_card_path.exists():
        raise FileNotFoundError(f"攻击卡不存在：{attack_card_path}")

    if defense_card_path.exists() and not args.force:
        raise FileExistsError(
            f"防御卡已存在：{defense_card_path}，如需覆盖请加 --force"
        )

    attack_card = load_yaml(attack_card_path)
    attack_cases = load_yaml(attack_cases_path) if attack_cases_path.exists() else None

    prompt = build_prompt(attack_card, attack_cases)
    print("[*] 调用本地 LLM 生成防御卡，scenario_id =", scenario_id)
    print("[*] Prompt 预览（前 400 字）：")
    print(prompt[:400], "...\n")

    raw = call_ollama(prompt, model=args.model)
    print("[*] LLM 原始输出预览（前 400 字）：")
    print(raw[:400], "...\n")

    defense_card = parse_llm_yaml(raw)

    # 补齐 / 校正关键字段
    defense_card.setdefault("scenario_id", scenario_id)
    if "attack_title" not in defense_card and "title" in attack_card:
        defense_card["attack_title"] = attack_card["title"]

    dump_yaml(defense_card, defense_card_path)
    print(f"[+] 防御卡已保存：{defense_card_path}")


if __name__ == "__main__":
    main()
