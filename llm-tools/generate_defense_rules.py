from pathlib import Path
import argparse
import yaml
import sys

CURRENT_DIR = Path(__file__).resolve().parent
if str(CURRENT_DIR) not in sys.path:
    sys.path.insert(0, str(CURRENT_DIR))

from llm_client import OllamaClient


class DefenseRuleGenerator:
    def __init__(self, llm_base_url: str, llm_model: str):
        self.client = OllamaClient(llm_base_url, llm_model)

    def load_yaml(self, path: str) -> dict:
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"YAML 不存在: {p}")
        with p.open("r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        if not isinstance(data, dict):
            raise ValueError(f"YAML 顶层必须是 dict: {p}")
        return data

    def generate_rules(self, attack_card_file: str, attack_case_file: str) -> dict:
        """
        生成完整 defense_card
        """
        attack_card = self.load_yaml(attack_card_file)
        attack_case = self.load_yaml(attack_case_file)

        family = self.infer_attack_family(attack_card, attack_case)
        defense_card = self.build_base_defense_card(attack_card, attack_case, family)

        # 可选：用 LLM 仅补充说明性字段，不覆盖核心规则字段
        llm_patch = self.generate_llm_patch(attack_card, attack_case, family)
        defense_card = self.merge_patch(defense_card, llm_patch)

        return defense_card

    def infer_attack_family(self, attack_card: dict, attack_case: dict) -> str:
        """
        根据 attack_card / attack_case 判断攻击场景家族
        """
        scenario_id = str(attack_card.get("id", "")).lower()
        title = str(attack_card.get("title", "")).lower()
        tags = " ".join(attack_card.get("tags", []) or []).lower()

        weaknesses = " ".join(attack_card.get("weaknesses", []) or []).lower()
        constraints = " ".join(
            attack_card.get("target", {}).get("constraints", []) or []
        ).lower()

        case_text = yaml.safe_dump(attack_case, allow_unicode=True, sort_keys=False).lower()

        attack_text = " ".join(
            [
                scenario_id,
                title,
                tags,
                weaknesses,
                constraints,
                case_text,
            ]
        )

        # 1) Content-Type 伪造类
        if (
            "content-type" in attack_text
            or "content_type" in attack_text
            or "$_files['type']" in attack_text
            or "$_server['content_type']" in attack_text
        ):
            return "content_type_spoofing"

        # 2) 原始 PHP 上传类
        if (
            "raw-php" in scenario_id
            or "raw php" in attack_text
            or "dvwa-upload-low-raw-php" in scenario_id
        ):
            return "raw_php_upload"

        # 3) 图片马 / getimagesize / polyglot 类
        if (
            "getimagesize" in attack_text
            or "polyglot" in attack_text
            or "图片马" in attack_text
            or "image bypass" in attack_text
        ):
            return "image_polyglot"

        # 4) 默认兜底
        return "generic_upload_risk"

    def build_base_defense_card(
        self,
        attack_card: dict,
        attack_case: dict,
        family: str,
    ) -> dict:
        """
        构造标准化 defense_card，并输出 handler + params + emit_reason
        """
        scenario_id = attack_card.get("id", "unknown-scenario")
        attack_title = attack_card.get("title", scenario_id)
        attack_tags = attack_card.get("tags", []) or []

        base = {
            "scenario_id": scenario_id,
            "attack_title": attack_title,
            "attack_summary": "",
            "attack_type_tags": ["file_upload"],
            "defense_goals": [],
            "gateway_recommendations": [],
            "engine_recommendations": {
                "clamav": {
                    "enabled": True,
                    "policy": "所有上传文件执行 ClamAV 扫描，命中即 BLOCK"
                },
                "cdr": {
                    "enabled": False,
                    "targets": [],
                    "policy": "根据具体场景决定是否启用 CDR"
                }
            },
            "logging_and_metrics": {
                "log_fields": [
                    "scenario_id",
                    "decision",
                    "reason",
                    "http_content_type",
                    "actual_mime",
                    "client_ip",
                    "file_size",
                    "file_extension",
                ],
                "metrics": [],
            },
            "dashboard_hints": [],
            "notes": "",
            "risk_level": attack_card.get("risk_level", "lab_only"),
            "tags": list(set(["defense"] + attack_tags)),
        }

        # ---------- Content-Type 伪造 ----------
        if family == "content_type_spoofing":
            base["attack_type_tags"] = [
                "file_upload",
                "content_type_spoofing",
                "mime_mismatch",
                "webshell_delivery",
            ]
            base["defense_goals"] = [
                "不再仅依赖 HTTP Content-Type 判定文件类型",
                "记录声明类型与真实 MIME 家族不一致的请求",
                "阻断伪装为图片的脚本/可疑上传",
            ]
            base["gateway_recommendations"] = [
                {
                    "id": "ct-mismatch-flag-and-log",
                    "handler": "flag_if_mime_family_mismatch",
                    "params": {},
                    "action": "FLAG",
                    "emit_reason": "flag:ct_mismatch",
                    "description": "记录声明类型与真实 MIME 家族不一致的上传请求",
                    "false_positive_risk": "low",
                    "when_to_trigger": [
                        "http_content_type family != actual_mime family"
                    ],
                    "notes": ["用于统计、审计和后续优化"],
                },
                {
                    "id": "ct-magic-mismatch-block",
                    "handler": "block_if_declared_prefix_and_actual_mime_in_set",
                    "params": {
                        "declared_prefix": "image/",
                        "mime_set": [
                            "text/x-php",
                            "application/x-httpd-php",
                            "text/x-shellscript",
                            "text/plain",
                            "application/x-empty",
                        ],
                    },
                    "action": "BLOCK",
                    "emit_reason": "rule:ct-magic-mismatch-block",
                    "description": "当请求头声称为 image/*，但真实内容像脚本/空文件/异常文本时直接阻断",
                    "false_positive_risk": "medium",
                    "when_to_trigger": [
                        "http_content_type startswith image/",
                        "actual_mime in suspicious/script-like mime set"
                    ],
                    "notes": ["用于 content-type 伪造绕过场景"],
                },
                {
                    "id": "php-upload-hard-block",
                    "handler": "block_if_actual_mime_in_set",
                    "params": {
                        "mime_set": [
                            "text/x-php",
                            "application/x-httpd-php",
                            "text/x-shellscript",
                        ]
                    },
                    "action": "BLOCK",
                    "emit_reason": "rule:php-upload-hard-block",
                    "description": "对真实 MIME 为 PHP 或脚本类的上传直接阻断",
                    "false_positive_risk": "low",
                    "when_to_trigger": [
                        "actual_mime in php/script mime set"
                    ],
                    "notes": ["上传接口强基线规则"],
                },
            ]
            base["logging_and_metrics"]["metrics"] = [
                {
                    "name": "ct_mismatch_rate",
                    "description": "Content-Type 家族与真实 MIME 家族不一致的请求比例",
                    "formula": "count(flag:ct_mismatch) / total_uploads",
                    "unit": "ratio",
                },
                {
                    "name": "ct_magic_mismatch_block_count",
                    "description": "被 ct-magic-mismatch-block 命中的请求数",
                    "formula": "count(rule:ct-magic-mismatch-block)",
                    "unit": "count",
                },
                {
                    "name": "php_upload_hard_block_count",
                    "description": "被 php-upload-hard-block 命中的请求数",
                    "formula": "count(rule:php-upload-hard-block)",
                    "unit": "count",
                },
            ]
            base["dashboard_hints"] = [
                "用折线图展示 ct_mismatch_rate",
                "用柱状图展示 ct-magic-mismatch-block 与 php-upload-hard-block 的命中次数",
                "用表格展示 scenario_id、reason、decision、http_content_type、actual_mime",
            ]
            return base

        # ---------- 原始 PHP 上传 ----------
        if family == "raw_php_upload":
            base["attack_type_tags"] = [
                "file_upload",
                "raw_php_upload",
                "script_upload",
                "webshell_delivery",
            ]
            base["defense_goals"] = [
                "阻断真实 PHP 文件上传",
                "阻断危险脚本扩展名上传",
                "对 MIME 识别为脚本的上传直接阻断",
            ]
            base["gateway_recommendations"] = [
                {
                    "id": "php-extension-block",
                    "handler": "block_if_ext_in_set",
                    "params": {
                        "ext_set": [".php", ".phtml", ".php5", ".phar"]
                    },
                    "action": "BLOCK",
                    "emit_reason": "rule:php-extension-block",
                    "description": "对扩展名为 .php、.phtml、.php5、.phar 等脚本扩展的文件直接阻断",
                    "false_positive_risk": "low",
                    "when_to_trigger": [
                        "file extension in php-like extension set"
                    ],
                    "notes": ["原始 PHP 上传场景的首要阻断规则"],
                },
                {
                    "id": "raw-php-upload-block",
                    "handler": "block_if_actual_mime_in_set",
                    "params": {
                        "mime_set": [
                            "text/x-php",
                            "application/x-httpd-php",
                            "text/x-shellscript",
                        ]
                    },
                    "action": "BLOCK",
                    "emit_reason": "rule:raw-php-upload-block",
                    "description": "对真实 MIME 或内容识别结果为 PHP/脚本类的文件直接阻断",
                    "false_positive_risk": "low",
                    "when_to_trigger": [
                        "actual_mime in php/script mime set"
                    ],
                    "notes": ["即使扩展名伪装也应拦截"],
                },
                {
                    "id": "script-mime-flag-and-log",
                    "handler": "flag_if_actual_mime_in_set",
                    "params": {
                        "mime_set": [
                            "text/x-php",
                            "application/x-httpd-php",
                            "text/x-shellscript",
                            "text/plain",
                            "application/x-empty",
                        ]
                    },
                    "action": "FLAG",
                    "emit_reason": "flag:script_mime_detected",
                    "description": "对 MIME 识别为脚本、文本型可疑内容的上传打标并记录",
                    "false_positive_risk": "medium",
                    "when_to_trigger": [
                        "actual_mime in suspicious/script-like mime set"
                    ],
                    "notes": ["用于统计与行为分析"],
                },
            ]
            base["logging_and_metrics"]["metrics"] = [
                {
                    "name": "php_extension_block_count",
                    "description": "被 php-extension-block 命中的请求数",
                    "formula": "count(rule:php-extension-block)",
                    "unit": "count",
                },
                {
                    "name": "raw_php_upload_block_count",
                    "description": "被 raw-php-upload-block 命中的请求数",
                    "formula": "count(rule:raw-php-upload-block)",
                    "unit": "count",
                },
                {
                    "name": "script_mime_flag_count",
                    "description": "被 script-mime-flag-and-log 标记的请求数",
                    "formula": "count(flag:script_mime_detected)",
                    "unit": "count",
                },
            ]
            base["dashboard_hints"] = [
                "用柱状图展示 php-extension-block 与 raw-php-upload-block 的命中次数",
                "将 raw_php_upload 单独作为场景分类展示",
                "用表格展示 scenario_id、reason、actual_mime、decision",
            ]
            return base

        # ---------- 图片马 / polyglot ----------
        if family == "image_polyglot":
            base["attack_type_tags"] = [
                "file_upload",
                "image_polyglot",
                "image_bypass",
                "webshell_delivery",
            ]
            base["defense_goals"] = [
                "识别图片文件中的尾部脚本、polyglot 结构和异常内容",
                "阻断伪装为图片的脚本型有效载荷",
                "对异常图片结构打标并为仪表盘提供统计",
            ]
            base["engine_recommendations"]["cdr"]["enabled"] = True
            base["engine_recommendations"]["cdr"]["targets"] = [
                "image/jpeg", "image/png", "image/gif"
            ]
            base["engine_recommendations"]["cdr"]["policy"] = "对图片类上传启用重解码/重编码以削弱 polyglot 和尾部脚本"

            base["gateway_recommendations"] = [
                {
                    "id": "image-structure-flag-and-log",
                    "handler": "flag_if_image_ext_and_actual_mime_in_set",
                    "params": {
                        "ext_set": [".jpg", ".jpeg", ".png", ".gif"],
                        "mime_set": ["text/plain", "application/x-empty"],
                    },
                    "action": "FLAG",
                    "emit_reason": "flag:image_structure_suspicious",
                    "description": "对图片结构异常、尾部附加文本、polyglot 可疑特征打标",
                    "false_positive_risk": "medium",
                    "when_to_trigger": [
                        "image structure is suspicious",
                        "tail data exists after valid image body"
                    ],
                    "notes": ["用于审计和后续聚合分析"],
                },
                {
                    "id": "image-polyglot-block",
                    "handler": "block_if_actual_mime_in_set",
                    "params": {
                        "mime_set": [
                            "text/x-php",
                            "application/x-httpd-php",
                            "text/x-shellscript",
                        ]
                    },
                    "action": "BLOCK",
                    "emit_reason": "rule:image-polyglot-block",
                    "description": "对内容像图片但同时携带明显脚本特征的文件直接阻断",
                    "false_positive_risk": "medium",
                    "when_to_trigger": [
                        "image file contains script-like payload indicators"
                    ],
                    "notes": ["用于图片马/polyglot 场景"],
                },
                {
                    "id": "php-tail-signature-block",
                    "handler": "block_if_actual_mime_in_set",
                    "params": {
                        "mime_set": [
                            "text/x-php",
                            "application/x-httpd-php",
                            "text/x-shellscript",
                        ]
                    },
                    "action": "BLOCK",
                    "emit_reason": "rule:php-tail-signature-block",
                    "description": "在图片尾部或注释段发现 PHP 标记时直接阻断",
                    "false_positive_risk": "low",
                    "when_to_trigger": [
                        "php tag found in image metadata or tail"
                    ],
                    "notes": ["针对典型图片尾部脚本"],
                },
            ]
            base["logging_and_metrics"]["metrics"] = [
                {
                    "name": "image_polyglot_block_count",
                    "description": "被 image-polyglot-block 命中的请求数",
                    "formula": "count(rule:image-polyglot-block)",
                    "unit": "count",
                },
                {
                    "name": "php_tail_signature_block_count",
                    "description": "被 php-tail-signature-block 命中的请求数",
                    "formula": "count(rule:php-tail-signature-block)",
                    "unit": "count",
                },
                {
                    "name": "image_structure_flag_count",
                    "description": "被 image-structure-flag-and-log 标记的请求数",
                    "formula": "count(flag:image_structure_suspicious)",
                    "unit": "count",
                },
            ]
            base["dashboard_hints"] = [
                "用柱状图展示 image-polyglot-block 与 php-tail-signature-block 的命中次数",
                "用趋势图展示图片结构异常标记数量",
                "单独展示 image_polyglot 类场景的拦截情况",
            ]
            return base

        # ---------- 默认兜底 ----------
        base["attack_type_tags"] = ["file_upload", "generic_upload_risk"]
        base["defense_goals"] = [
            "记录异常上传",
            "阻断明显不安全的脚本内容",
        ]
        base["gateway_recommendations"] = [
            {
                "id": "generic-upload-risk-flag",
                "handler": "flag_if_actual_mime_in_set",
                "params": {
                    "mime_set": [
                        "text/x-php",
                        "application/x-httpd-php",
                        "text/x-shellscript",
                        "text/plain",
                        "application/x-empty",
                    ]
                },
                "action": "FLAG",
                "emit_reason": "flag:generic_upload_risk",
                "description": "对异常 MIME 或危险扩展名进行记录",
                "false_positive_risk": "medium",
                "when_to_trigger": [
                    "mime or extension is suspicious"
                ],
                "notes": ["通用兜底规则"],
            }
        ]
        return base

    def generate_llm_patch(self, attack_card: dict, attack_case: dict, family: str) -> dict:
        """
        只让 LLM 补充说明性字段，不允许它生成核心 rule id。
        """
        system_prompt = """你现在要为文件上传攻击场景补充防御说明信息。
只输出 YAML，不要输出解释文字，不要输出代码块。
你只能输出以下字段：
attack_summary
defense_goals
dashboard_hints
notes
"""

        user_prompt = f"""当前场景家族: {family}

请基于下面的攻击卡和攻击样本，用中文补充 defense card 的说明性字段。
不要修改或发明规则 ID，不要输出 gateway_recommendations，不要输出 metrics。

输出格式必须是 YAML，例如：

attack_summary: |
  这是摘要

defense_goals:
  - 目标1
  - 目标2

dashboard_hints:
  - 建议1
  - 建议2

notes: |
  这是补充说明

下面是 attack_card:
{yaml.safe_dump(attack_card, allow_unicode=True, sort_keys=False)}

下面是 attack_case:
{yaml.safe_dump(attack_case, allow_unicode=True, sort_keys=False)}
"""
        try:
            llm_text = self.client.chat(system_prompt, user_prompt)
            patch = yaml.safe_load(llm_text)
            if not isinstance(patch, dict):
                return {}
            return patch
        except Exception as e:
            print(f"[WARN] generate_llm_patch failed: {e}")
            return {}

    def merge_patch(self, defense_card: dict, patch: dict) -> dict:
        """
        仅允许 patch 覆盖说明性字段，不允许覆盖 gateway_recommendations / metrics / log_fields。
        """
        if not patch:
            return defense_card

        for key in ["attack_summary", "defense_goals", "dashboard_hints", "notes"]:
            if key in patch and patch[key]:
                defense_card[key] = patch[key]

        return defense_card

    def save_rules(self, defense_card: dict, output_file: str) -> None:
        output_path = Path(output_file)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(defense_card, f, allow_unicode=True, sort_keys=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate defense card from attack card and attack case")
    parser.add_argument("--attack-card", required=True, help="Path to attack card yaml")
    parser.add_argument("--attack-case", required=True, help="Path to attack case yaml")
    parser.add_argument("--output", required=True, help="Output defense card yaml path")
    parser.add_argument("--llm-base-url", default="http://192.168.198.1:11434")
    parser.add_argument("--llm-model", default="phi3:mini")

    args = parser.parse_args()

    generator = DefenseRuleGenerator(args.llm_base_url, args.llm_model)
    defense_card = generator.generate_rules(args.attack_card, args.attack_case)
    generator.save_rules(defense_card, args.output)

    print(f"[OK] defense card saved to: {args.output}")