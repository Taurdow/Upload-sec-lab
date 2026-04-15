from pathlib import Path
import sys
import yaml
from textwrap import dedent

from rag_backend import AttackKB


def call_llm(system_prompt: str, user_prompt: str) -> str:
    """
    现在先不用真正调用大模型。
    这个函数只把 prompt 打印出来，方便你复制到 ChatGPT 或以后自己的 LLM 里。

    将来如果要接入 API / 本地模型：
    - 在这里写 requests / openai 调用
    - 返回真实的 LLM 输出字符串
    """
    print("============[SYSTEM PROMPT]============")
    print(system_prompt)
    print("============[USER PROMPT]==============")
    print(user_prompt)
    print("=======================================")
    return "（当前为占位输出；请把上面的 prompt 粘贴到 LLM 中获取真实建议。）"


def build_prompt_from_cards(query: str, kb: AttackKB, top_k: int = 3):
    """根据 query 从攻击卡知识库中检索 top_k 张卡，并拼出完整 prompt。"""
    results = kb.search(query, top_k=top_k)

    if not results:
        raise RuntimeError("知识库中没有找到任何攻击卡，请先在 kb/attack-cards 下放入 YAML 文件。")

    contexts = []
    for card, score in results:
        data = yaml.safe_load(card.path.read_text(encoding="utf-8"))
        ctx = (
            f"### 攻击卡 {card.id} ({card.title})  相似度得分={score:.3f}\n"
            f"{yaml.dump(data, allow_unicode=True)}"
        )
        contexts.append(ctx)

    context_text = "\n\n".join(contexts)

    system_prompt = dedent(
        """
        你是一名安全研究员助手，负责生成**文件上传安全测试用例**。
        所有建议仅用于研究者自建的本地靶场和上传安全网关的防御评估，
        不面向任何真实生产系统或互联网站点。

        请避免给出针对真实站点的攻击指南，只讨论“如何构造实验样本”和
        “如何评估防御效果”。
        """
    ).strip()

    user_prompt = dedent(
        f"""
        研究者给出的场景描述（query）如下：
        ---
        {query}
        ---

        系统从攻击知识库中检索到以下“攻击卡”作为参考上下文（仅用于本地靶场）：
        ---
        {context_text}
        ---

        请根据上述上下文，设计若干条**文件上传测试用例**，用于评估上传安全网关。
        要求每条测试用例包含以下字段（请以 Markdown 表格形式输出）：

        - scenario_id: 适用的攻击卡 id（例如 dvwa-upload-medium-ext-filter）
        - sample_id: 此测试样本的唯一名字，建议使用英文/拼音
        - expected_label: 期望标签，benign 或 malicious
        - file_ext: 上传时使用的扩展名，例如 jpg/png/php 等
        - idea: 对文件内容结构的简要说明（是否图片马、是否伪造 Content-Type、是否双扩展名等）

        注意：
        - 这些测试样本只用于生成本地数据集，评估上传网关（规则/CDR/ClamAV 等）的效果；
        - 不要描述如何攻击互联网上的真实目标。
        """
    ).strip()

    return system_prompt, user_prompt


def main():
    kb = AttackKB()
    kb.build_index()

    # 支持从命令行传入 query，没传就用一个默认例子
    if len(sys.argv) > 1:
        query = " ".join(sys.argv[1:])
    else:
        query = (
            "我想测试 DVWA Upload Medium 场景下，"
            "双扩展名和图片马对上传安全网关 规则+CDR+ClamAV 的影响"
        )

    system_prompt, user_prompt = build_prompt_from_cards(query, kb, top_k=3)
    answer = call_llm(system_prompt, user_prompt)

    print("\n============[LLM ANSWER PLACEHOLDER]============")
    print(answer)
    print("================================================")


if __name__ == "__main__":
    main()
