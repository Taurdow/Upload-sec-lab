from fastapi import FastAPI, File, UploadFile, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from pathlib import Path
from datetime import datetime
from io import BytesIO
from collections import Counter, defaultdict
import os
import threading
import time
import csv
import subprocess
import yaml
import logging
from collections import Counter, defaultdict
import subprocess
import shlex
import asyncio

from pydantic import BaseModel

import magic
import clamd
from PIL import Image
import requests

from sqlalchemy import (
    create_engine,
    Column,
    Integer,
    String,
    DateTime,
    Text,
    BigInteger,
    text,
)
from sqlalchemy.orm import declarative_base, sessionmaker


# =========================================================
# 日志
# =========================================================
logger = logging.getLogger(__name__)
logger.setLevel(logging.DEBUG)
if not logger.handlers:
    ch = logging.StreamHandler()
    ch.setLevel(logging.DEBUG)
    formatter = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s")
    ch.setFormatter(formatter)
    logger.addHandler(ch)


# =========================================================
# 基本配置
# =========================================================
DB_DSN = os.getenv(
    "DB_DSN",
    "postgresql+psycopg2://upload_user:upload_pass@172.17.0.1:5432/upload_logs",
)
CLAMAV_HOST = os.getenv("CLAMAV_HOST", "172.17.0.1")
CLAMAV_PORT = int(os.getenv("CLAMAV_PORT", "3310"))

UPLOAD_DIR = Path("/app/uploads")
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

EVAL_RESULTS_DIR = Path(os.getenv("EVAL_RESULTS_DIR", "/app/eval_results"))
EVAL_RESULTS_DIR.mkdir(parents=True, exist_ok=True)

KB_ROOT = Path("/app/kb")
ATTACK_CARDS_DIR = KB_ROOT / "attack_cards"
ATTACK_CASES_DIR = KB_ROOT / "attack_cases"
DEFENSE_CARDS_DIR = Path(os.getenv("DEFENSE_CARDS_DIR", "/app/kb/defense_cards"))
WORKSPACE_ROOT = Path(os.getenv("WORKSPACE_ROOT", "/workspace"))

ATTACK_CARDS_DIR = WORKSPACE_ROOT / "kb" / "attack_cards"
ATTACK_CASES_DIR = WORKSPACE_ROOT / "kb" / "attack_cases"

ATTACK_CASE_GENERATOR_SCRIPT = Path(
    os.getenv("ATTACK_CASE_GENERATOR_SCRIPT", "/workspace/llm-tools/attack_case_generator.py")
)
SAMPLE_GENERATOR_SCRIPT = Path(
    os.getenv("SAMPLE_GENERATOR_SCRIPT", "/workspace/generate_samples_from_cases.py")
)
DEFENSE_GENERATOR_SCRIPT = Path(
    os.getenv("DEFENSE_GENERATOR_SCRIPT", "/workspace/llm-tools/generate_defense_rules.py")
)
EVAL_SCRIPT = Path(
    os.getenv("EVAL_SCRIPT", "/workspace/eval_gateway.py")
)

# 允许的扩展名 & MIME（基线规则）
ALLOWED_EXT = {".jpg", ".jpeg", ".png", ".gif", ".pdf"}
ALLOWED_MIME = {
    "image/jpeg",
    "image/png",
    "image/gif",
    "application/pdf",
}

# 网关后端映射
BACKENDS = {
    "vuln-api": os.getenv("VULN_API_URL", "http://vuln-api:8000/upload"),
}


# =========================================================
# defense cards 缓存
# =========================================================
DEFENSE_PROFILES: dict = {}
DEFENSE_PROFILES_LOCK = threading.Lock()
DEFENSE_CARDS_MTIME = 0.0
DEFENSE_LAST_RELOAD_TS = 0.0


def get_defense_cards_mtime() -> float:
    """
    获取 defense_cards 目录下所有 *-defense.yaml 的最新修改时间。
    """
    if not DEFENSE_CARDS_DIR.exists():
        return 0.0

    mtimes = []
    for path in DEFENSE_CARDS_DIR.glob("*-defense.yaml"):
        try:
            mtimes.append(path.stat().st_mtime)
        except Exception:
            continue

    return max(mtimes) if mtimes else 0.0


def load_defense_profiles() -> dict:
    """
    从 defense_cards 目录加载所有 defense_card YAML，返回 dict[scenario_id] = profile
    """
    profiles: dict = {}

    if not DEFENSE_CARDS_DIR.exists():
        logger.warning(f"defense_cards dir not found: {DEFENSE_CARDS_DIR}")
        return profiles

    for path in sorted(DEFENSE_CARDS_DIR.glob("*-defense.yaml")):
        try:
            with path.open("r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
        except Exception as e:
            logger.warning(f"failed to load defense_card {path}: {e}")
            continue

        if not isinstance(data, dict):
            logger.warning(f"defense_card is not dict: {path}")
            continue

        scenario_id = data.get("scenario_id")
        if not scenario_id:
            logger.warning(f"defense_card missing scenario_id: {path}")
            continue

        profiles[scenario_id] = data
        logger.info(f"Loaded defense profile: {scenario_id} from {path}")

    return profiles


def refresh_defense_profiles_if_needed(force: bool = False) -> None:
    """
    如有需要则刷新 defense profile 缓存。
    - force=True: 强制刷新
    - 否则：仅当 defense_cards 目录修改时间变化时刷新
    """
    global DEFENSE_PROFILES, DEFENSE_CARDS_MTIME, DEFENSE_LAST_RELOAD_TS

    current_mtime = get_defense_cards_mtime()
    need_reload = force or (current_mtime > DEFENSE_CARDS_MTIME)

    if not need_reload:
        return

    with DEFENSE_PROFILES_LOCK:
        current_mtime = get_defense_cards_mtime()
        need_reload = force or (current_mtime > DEFENSE_CARDS_MTIME)
        if not need_reload:
            return

        new_profiles = load_defense_profiles()
        DEFENSE_PROFILES = new_profiles
        DEFENSE_CARDS_MTIME = current_mtime
        DEFENSE_LAST_RELOAD_TS = time.time()

        logger.info(
            f"defense profiles reloaded, count={len(DEFENSE_PROFILES)}, "
            f"mtime={DEFENSE_CARDS_MTIME}, ts={DEFENSE_LAST_RELOAD_TS}"
        )


# =========================================================
# 数据库模型
# =========================================================
Base = declarative_base()
engine = create_engine(DB_DSN, echo=False, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


class UploadLog(Base):
    __tablename__ = "upload_logs"

    id = Column(Integer, primary_key=True, index=True)
    ts = Column(DateTime, default=datetime.utcnow)
    client_ip = Column(String(64))
    src_app = Column(String(64))
    filename = Column(String(255))
    saved_path = Column(String(512))
    size_bytes = Column(BigInteger)
    ext = Column(String(32))
    mime_sniff = Column(String(128))
    magic_desc = Column(String(256))
    verdict = Column(String(32))  # ALLOW / BLOCK / ERROR
    reasons = Column(Text)
    clamav_result = Column(String(256))


# 尝试建表；若数据库未就绪，不让应用直接崩溃
try:
    Base.metadata.create_all(bind=engine)
except Exception as e:
    logger.warning(f"Base.metadata.create_all failed at startup: {e}")


def log_event(**kwargs) -> None:
    """
    写入一条上传日志，不抛异常影响主流程。
    """
    session = SessionLocal()
    try:
        log = UploadLog(**kwargs)
        session.add(log)
        session.commit()
    except Exception as e:
        session.rollback()
        logger.error(f"log_event failed: {e}")
    finally:
        session.close()


# =========================================================
# Pydantic 请求模型
# =========================================================
class EvalRunRequest(BaseModel):
    mode: str = "rules_cdr_av"
    source: str = "llm_ct_only"
    gateway_url: str = "http://127.0.0.1:9000/gateway/upload?src=eval"
    datasets: list[str] | None = None
    scenario_id: str | None = None


class FullPipelineRequest(BaseModel):
    scenario_id: str
    mode: str = "rules_cdr_av"
    source: str = "llm_ct_only"
    gateway_url: str = "http://127.0.0.1:9000/gateway/upload?src=eval"


class DefenseCardSaveRequest(BaseModel):
    filename: str
    content: str

class ScenarioActionRequest(BaseModel):
    scenario_id: str


# =========================================================
# 安全处理工具
# =========================================================
def sanitize_image(raw_bytes: bytes, ext: str) -> bytes:
    """
    简单 CDR：对图片进行重解码+重编码，去掉多余元数据。
    非图片类型直接原样返回。
    """
    try:
        if ext.lower() not in {".jpg", ".jpeg", ".png", ".gif"}:
            return raw_bytes

        img = Image.open(BytesIO(raw_bytes))
        buf = BytesIO()

        if ext.lower() in {".jpg", ".jpeg"}:
            img = img.convert("RGB")
            img.save(buf, format="JPEG", quality=90)
        elif ext.lower() == ".png":
            img.save(buf, format="PNG")
        elif ext.lower() == ".gif":
            img.save(buf, format="GIF")

        return buf.getvalue()
    except Exception:
        # CDR 失败，先保守返回原始数据
        return raw_bytes


def clamav_scan(raw_bytes: bytes) -> str:
    """
    调用 ClamAV 扫描，返回结果字符串。
    OK / FOUND:xxx / ERROR:xxx
    """
    try:
        cd = clamd.ClamdNetworkSocket(
            host=CLAMAV_HOST,
            port=CLAMAV_PORT,
            timeout=10,
        )
        result = cd.instream(BytesIO(raw_bytes))
        status, sig = result.get("stream", ("UNKNOWN", None))
        if status == "OK":
            return "OK"
        elif status == "FOUND":
            return f"FOUND:{sig}"
        else:
            return f"{status}:{sig}"
    except Exception as e:
        return f"ERROR:{e}"


def evaluate_file(raw: bytes, filename: str) -> dict:
    """
    基线防御逻辑：扩展名 + MIME + CDR + ClamAV
    """
    size_bytes = len(raw)
    ext = Path(filename).suffix

    reasons: list[str] = []

    # 1) 扩展名
    if ext.lower() not in ALLOWED_EXT:
        reasons.append(f"bad_ext:{ext}")

    # 2) MIME / 魔数
    mime_sniff = magic.from_buffer(raw, mime=True)
    magic_desc = magic.from_buffer(raw, mime=False)

    if mime_sniff not in ALLOWED_MIME:
        reasons.append(f"bad_mime:{mime_sniff}")

    # 3) CDR
    sanitized = sanitize_image(raw, ext)

    # 4) ClamAV
    clamav_result = clamav_scan(sanitized)
    if not clamav_result.startswith("OK"):
        reasons.append(f"clamav:{clamav_result}")

    verdict = "ALLOW" if not reasons else "BLOCK"

    return {
        "size_bytes": size_bytes,
        "ext": ext,
        "mime_sniff": mime_sniff,
        "magic_desc": magic_desc,
        "sanitized": sanitized,
        "clamav_result": clamav_result,
        "reasons": reasons,
        "verdict": verdict,
    }


# =========================================================
# defense rule handler 工具
# =========================================================
def _get_http_family(http_ct: str) -> str:
    http_ct = (http_ct or "").lower()
    return http_ct.split("/", 1)[0] if "/" in http_ct else http_ct


def _get_mime_family(actual_mime: str) -> str:
    actual_mime = (actual_mime or "").lower()
    return actual_mime.split("/", 1)[0] if "/" in actual_mime else actual_mime


def _append_reason(reasons: list[str], reason: str) -> None:
    if reason and reason not in reasons:
        reasons.append(reason)


def _lower_set(values) -> set[str]:
    if not values:
        return set()
    return {str(v).lower() for v in values}


# =========================================================
# 通用 handler
# =========================================================
def handler_flag_if_mime_family_mismatch(context: dict, params: dict) -> tuple[bool, str | None]:
    http_ct = context["http_ct"]
    actual_mime = context["actual_mime"]

    http_family = _get_http_family(http_ct)
    actual_family = _get_mime_family(actual_mime)

    if http_family and actual_family and http_family != actual_family:
        return True, None
    return False, None


def handler_block_if_declared_prefix_and_actual_mime_in_set(context: dict, params: dict) -> tuple[bool, str | None]:
    http_ct = context["http_ct"]
    actual_mime = context["actual_mime"]

    declared_prefix = str(params.get("declared_prefix", "")).lower()
    mime_set = _lower_set(params.get("mime_set", []))

    if declared_prefix and http_ct.startswith(declared_prefix) and actual_mime in mime_set:
        return True, None
    return False, None


def handler_block_if_actual_mime_in_set(context: dict, params: dict) -> tuple[bool, str | None]:
    actual_mime = context["actual_mime"]
    mime_set = _lower_set(params.get("mime_set", []))

    if actual_mime in mime_set:
        return True, None
    return False, None


def handler_flag_if_actual_mime_in_set(context: dict, params: dict) -> tuple[bool, str | None]:
    actual_mime = context["actual_mime"]
    mime_set = _lower_set(params.get("mime_set", []))

    if actual_mime in mime_set:
        return True, None
    return False, None


def handler_block_if_ext_in_set(context: dict, params: dict) -> tuple[bool, str | None]:
    ext = context["ext"]
    ext_set = _lower_set(params.get("ext_set", []))

    if ext in ext_set:
        return True, None
    return False, None


def handler_flag_if_image_ext_and_actual_mime_in_set(context: dict, params: dict) -> tuple[bool, str | None]:
    ext = context["ext"]
    actual_mime = context["actual_mime"]

    ext_set = _lower_set(params.get("ext_set", [".jpg", ".jpeg", ".png", ".gif"]))
    mime_set = _lower_set(params.get("mime_set", []))

    if ext in ext_set and actual_mime in mime_set:
        return True, None
    return False, None


RULE_HANDLERS = {
    "flag_if_mime_family_mismatch": handler_flag_if_mime_family_mismatch,
    "block_if_declared_prefix_and_actual_mime_in_set": handler_block_if_declared_prefix_and_actual_mime_in_set,
    "block_if_actual_mime_in_set": handler_block_if_actual_mime_in_set,
    "flag_if_actual_mime_in_set": handler_flag_if_actual_mime_in_set,
    "block_if_ext_in_set": handler_block_if_ext_in_set,
    "flag_if_image_ext_and_actual_mime_in_set": handler_flag_if_image_ext_and_actual_mime_in_set,
}


def normalize_rule(rule: dict) -> dict:
    """
    把旧版 rule（只有 id）转换成新版 handler + params 结构。
    旧卡不需要全部重写也能继续使用。
    """
    if not isinstance(rule, dict):
        return {}

    if rule.get("handler"):
        return rule

    rid = rule.get("id", "")

    strong_script_mimes = [
        "text/x-php",
        "application/x-httpd-php",
        "text/x-shellscript",
    ]
    weak_suspicious_mimes = [
        "text/plain",
        "application/x-empty",
    ]

    legacy_map = {
        "ct-mismatch-flag-and-log": {
            "id": rid,
            "handler": "flag_if_mime_family_mismatch",
            "params": {},
            "action": "FLAG",
            "emit_reason": "flag:ct_mismatch",
        },
        "ct-magic-mismatch-block": {
            "id": rid,
            "handler": "block_if_declared_prefix_and_actual_mime_in_set",
            "params": {
                "declared_prefix": "image/",
                "mime_set": strong_script_mimes + weak_suspicious_mimes,
            },
            "action": "BLOCK",
            "emit_reason": "rule:ct-magic-mismatch-block",
        },
        "php-upload-hard-block": {
            "id": rid,
            "handler": "block_if_actual_mime_in_set",
            "params": {
                "mime_set": strong_script_mimes,
            },
            "action": "BLOCK",
            "emit_reason": "rule:php-upload-hard-block",
        },
        "php-extension-block": {
            "id": rid,
            "handler": "block_if_ext_in_set",
            "params": {
                "ext_set": [".php", ".phtml", ".php5", ".phar"],
            },
            "action": "BLOCK",
            "emit_reason": "rule:php-extension-block",
        },
        "raw-php-upload-block": {
            "id": rid,
            "handler": "block_if_actual_mime_in_set",
            "params": {
                "mime_set": strong_script_mimes,
            },
            "action": "BLOCK",
            "emit_reason": "rule:raw-php-upload-block",
        },
        "script-mime-flag-and-log": {
            "id": rid,
            "handler": "flag_if_actual_mime_in_set",
            "params": {
                "mime_set": strong_script_mimes + weak_suspicious_mimes,
            },
            "action": "FLAG",
            "emit_reason": "flag:script_mime_detected",
        },
        "image-structure-flag-and-log": {
            "id": rid,
            "handler": "flag_if_image_ext_and_actual_mime_in_set",
            "params": {
                "ext_set": [".jpg", ".jpeg", ".png", ".gif"],
                "mime_set": weak_suspicious_mimes,
            },
            "action": "FLAG",
            "emit_reason": "flag:image_structure_suspicious",
        },
        "image-polyglot-block": {
            "id": rid,
            "handler": "block_if_actual_mime_in_set",
            "params": {
                "mime_set": strong_script_mimes,
            },
            "action": "BLOCK",
            "emit_reason": "rule:image-polyglot-block",
        },
        "php-tail-signature-block": {
            "id": rid,
            "handler": "block_if_actual_mime_in_set",
            "params": {
                "mime_set": strong_script_mimes,
            },
            "action": "BLOCK",
            "emit_reason": "rule:php-tail-signature-block",
        },
    }

    return legacy_map.get(rid, rule)


def apply_defense_profile(
    info: dict,
    http_ct: str = "",
    scenario_id: str | None = None,
    **kwargs,
) -> dict:
    """
    通用 defense_card 执行引擎：
    - 读取 defense_card
    - 把每条 rule 规范化为 handler + params
    - 自动分派到通用 handler
    - 把 profile / flag / rule 写入 reasons
    """

    if not http_ct:
        http_ct = kwargs.get("http_content_type", "") or ""

    http_ct = (http_ct or "").lower()
    actual_mime = (info.get("mime_sniff") or "").lower()
    ext = (info.get("ext") or "").lower()
    reasons = list(info.get("reasons") or [])
    verdict = info.get("verdict", "ALLOW")

    # 没有场景 ID
    if not scenario_id:
        _append_reason(reasons, "profile:none")
        info["reasons"] = reasons
        info["verdict"] = verdict
        return info

    profile = DEFENSE_PROFILES.get(scenario_id)

    # 没有对应防御卡
    if not profile:
        _append_reason(reasons, "profile:none")
        info["reasons"] = reasons
        info["verdict"] = verdict
        info["scenario_id"] = scenario_id
        info["http_content_type"] = http_ct
        return info

    # 有防御卡，记录参与痕迹
    _append_reason(reasons, f"profile:{scenario_id}")

    rules = profile.get("gateway_recommendations") or []
    if not isinstance(rules, list):
        rules = []

    context = {
        "http_ct": http_ct,
        "actual_mime": actual_mime,
        "ext": ext,
        "info": info,
    }

    try:
        for raw_rule in rules:
            rule = normalize_rule(raw_rule)
            if not isinstance(rule, dict):
                continue

            handler_name = rule.get("handler", "")
            handler = RULE_HANDLERS.get(handler_name)
            if not handler:
                logger.debug(f"[DEFENSE] unknown handler: {handler_name}, rule={rule.get('id')}")
                continue

            params = rule.get("params", {}) or {}
            action = str(rule.get("action", "")).upper()
            emit_reason = rule.get("emit_reason", "")

            matched, _detail = handler(context, params)
            if not matched:
                continue

            _append_reason(reasons, emit_reason)

            if action == "BLOCK":
                verdict = "BLOCK"

    except Exception as e:
        logger.exception(f"[DEFENSE] apply_defense_profile failed: scenario={scenario_id}, err={e}")
        _append_reason(reasons, f"defense_profile_error:{e}")

    info["verdict"] = verdict
    info["reasons"] = reasons
    info["scenario_id"] = scenario_id
    info["http_content_type"] = http_ct

    return info


# =========================================================
# 仪表盘辅助函数
# =========================================================
def safe_float(v, default=0.0):
    try:
        return float(v)
    except Exception:
        return default


def check_db_status() -> dict:
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return {"ok": True, "message": "db ok"}
    except Exception as e:
        return {"ok": False, "message": str(e)}


def check_clamav_status() -> dict:
    try:
        cd = clamd.ClamdNetworkSocket(
            host=CLAMAV_HOST,
            port=CLAMAV_PORT,
            timeout=5,
        )
        try:
            pong = cd.ping()
            return {"ok": True, "message": str(pong)}
        except Exception:
            return {"ok": True, "message": "clamav reachable"}
    except Exception as e:
        return {"ok": False, "message": str(e)}


def list_eval_csv_files() -> list[Path]:
    if not EVAL_RESULTS_DIR.exists():
        return []

    files = []
    for p in EVAL_RESULTS_DIR.glob("*.csv"):
        try:
            if p.is_file() and p.stat().st_size > 0:
                files.append(p)
        except Exception as e:
            logger.warning(f"[RUNS] skip bad csv file {p}: {e}")

    return sorted(files, key=lambda p: p.stat().st_mtime, reverse=True)


def read_eval_rows(csv_path: Path) -> list[dict]:
    rows = []
    if not csv_path.exists():
        return rows

    try:
        with csv_path.open("r", encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            if not reader.fieldnames:
                return []

            for row in reader:
                if not isinstance(row, dict):
                    continue
                rows.append(row)
    except Exception as e:
        logger.exception(f"[RUNS] failed to read csv {csv_path}: {e}")
        return []

    return rows


def summarize_eval_rows(rows: list[dict]) -> dict:
    tp = fp = fn = tn = 0
    total_latency = 0.0
    latency_count = 0
    mal_total = 0

    run_mode = rows[0]["run_mode"] if rows else ""
    source = rows[0]["source"] if rows else ""

    for row in rows:
        label = (row.get("label") or "").lower()
        verdict = (row.get("gateway_verdict") or "").upper()

        true_is_mal = (label == "malicious")
        pred_is_mal = (verdict == "BLOCK")

        if true_is_mal:
            mal_total += 1

        latency = safe_float(row.get("latency", 0.0))
        if latency > 0:
            total_latency += latency
            latency_count += 1

        if true_is_mal and pred_is_mal:
            tp += 1
        elif (not true_is_mal) and pred_is_mal:
            fp += 1
        elif (not true_is_mal) and (not pred_is_mal):
            tn += 1
        elif true_is_mal and (not pred_is_mal):
            fn += 1

    total = tp + fp + fn + tn
    bypass_rate = (fn / mal_total) if mal_total else 0.0
    avg_latency = (total_latency / latency_count) if latency_count else 0.0

    return {
        "run_mode": run_mode,
        "source": source,
        "total": total,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "malicious_total": mal_total,
        "bypass_rate": bypass_rate,
        "avg_latency": avg_latency,
    }


def build_reason_counts(rows: list[dict]) -> list[dict]:
    counter = Counter()
    for row in rows:
        raw = row.get("reasons") or ""
        for part in raw.split(";"):
            p = part.strip()
            if p:
                counter[p] += 1
    return [{"reason": k, "count": v} for k, v in counter.most_common(20)]


def build_scenario_breakdown(rows: list[dict]) -> list[dict]:
    stat = defaultdict(lambda: {"total": 0, "tp": 0, "fp": 0, "fn": 0, "tn": 0})

    for row in rows:
        scenario_id = row.get("scenario_id") or "unknown"
        label = (row.get("label") or "").lower()
        verdict = (row.get("gateway_verdict") or "").upper()

        true_is_mal = (label == "malicious")
        pred_is_mal = (verdict == "BLOCK")

        stat[scenario_id]["total"] += 1

        if true_is_mal and pred_is_mal:
            stat[scenario_id]["tp"] += 1
        elif (not true_is_mal) and pred_is_mal:
            stat[scenario_id]["fp"] += 1
        elif (not true_is_mal) and (not pred_is_mal):
            stat[scenario_id]["tn"] += 1
        elif true_is_mal and (not pred_is_mal):
            stat[scenario_id]["fn"] += 1

    result = []
    for scenario_id, s in stat.items():
        result.append({"scenario_id": scenario_id, **s})
    result.sort(key=lambda x: x["scenario_id"])
    return result


def build_run_summary_from_path(csv_path: Path) -> dict:
    rows = read_eval_rows(csv_path)
    summary = summarize_eval_rows(rows)

    try:
        created_at = datetime.fromtimestamp(csv_path.stat().st_mtime).isoformat()
    except Exception:
        created_at = None

    summary["run_id"] = csv_path.stem
    summary["csv_file"] = csv_path.name
    summary["created_at"] = created_at
    return summary


def list_yaml_docs(dir_path: Path, include_content: bool = True) -> list[dict]:
    docs = []
    if not dir_path.exists():
        return docs

    for path in sorted(dir_path.glob("*.yaml")):
        try:
            content = path.read_text(encoding="utf-8")
            data = yaml.safe_load(content)
            if not isinstance(data, dict):
                data = {}
        except Exception:
            content = ""
            data = {}

        docs.append({
            "filename": path.name,
            "scenario_id": data.get("scenario_id") or data.get("id") or "",
            "title": data.get("attack_title") or data.get("title") or "",
            "path": str(path),
            "content": content if include_content else "",
        })

    return docs


def query_recent_upload_logs(limit: int = 20) -> list[dict]:
    session = SessionLocal()
    try:
        items = (
            session.query(UploadLog)
            .order_by(UploadLog.ts.desc())
            .limit(limit)
            .all()
        )
        return [
            {
                "id": x.id,
                "ts": x.ts.isoformat() if x.ts else None,
                "client_ip": x.client_ip,
                "src_app": x.src_app,
                "filename": x.filename,
                "saved_path": x.saved_path,
                "size_bytes": x.size_bytes,
                "ext": x.ext,
                "mime_sniff": x.mime_sniff,
                "magic_desc": x.magic_desc,
                "verdict": x.verdict,
                "reasons": x.reasons,
                "clamav_result": x.clamav_result,
            }
            for x in items
        ]
    finally:
        session.close()

def run_cmd(cmd: list[str], cwd: str | Path = "/workspace", timeout: int = 1800) -> dict:
    """
    在 gateway 容器内执行命令，返回 stdout/stderr/returncode。
    """
    try:
        result = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return {
            "ok": result.returncode == 0,
            "returncode": result.returncode,
            "cmd": " ".join(shlex.quote(x) for x in cmd),
            "stdout": result.stdout,
            "stderr": result.stderr,
        }
    except Exception as e:
        return {
            "ok": False,
            "returncode": -1,
            "cmd": " ".join(shlex.quote(x) for x in cmd),
            "stdout": "",
            "stderr": str(e),
        }

async def run_cmd_async(cmd: list[str], cwd: str | Path = "/workspace", timeout: int = 1800) -> dict:
    """
    把阻塞的 subprocess.run 放到线程里执行，避免堵死 FastAPI 事件循环。
    """
    return await asyncio.to_thread(run_cmd, cmd, cwd, timeout)


def scenario_attack_card_path(scenario_id: str) -> Path:
    return ATTACK_CARDS_DIR / f"{scenario_id}.yaml"

def load_attack_card_yaml(scenario_id: str) -> dict:
    path = scenario_attack_card_path(scenario_id)
    if not path.exists():
        return {}
    try:
        with path.open("r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        return data if isinstance(data, dict) else {}
    except Exception as e:
        logger.warning(f"[SCENARIO] failed to load attack card {path}: {e}")
        return {}

def infer_gateway_url_for_scenario(
    scenario_id: str,
    fallback_url: str = "http://127.0.0.1:9000/gateway/upload?src=eval",
) -> str:
    """
    根据攻击卡里的 target.app 自动决定评测应走 upload 还是 proxy-upload。
    """
    card = load_attack_card_yaml(scenario_id)
    target = card.get("target", {}) if isinstance(card, dict) else {}
    app_name = str(target.get("app", "")).strip().lower()

    if app_name == "vuln-api":
        return "http://127.0.0.1:9000/gateway/proxy-upload?backend=vuln-api&src=eval"

    # 其他场景默认走本地上传入口
    return fallback_url

def scenario_attack_case_path(scenario_id: str) -> Path:
    return ATTACK_CASES_DIR / f"{scenario_id}_cases_llm.yaml"


def scenario_defense_card_path(scenario_id: str) -> Path:
    return DEFENSE_CARDS_DIR / f"{scenario_id}-defense.yaml"


def count_samples_for_scenario(scenario_id: str) -> dict:
    benign_dir = WORKSPACE_ROOT / "dataset" / "benign"
    malicious_dir = WORKSPACE_ROOT / "dataset" / "malicious"

    benign_count = 0
    malicious_count = 0

    if benign_dir.exists():
        benign_count = sum(
            1 for p in benign_dir.glob(f"benign__{scenario_id}__*")
            if p.exists() and p.is_file()
        )

    if malicious_dir.exists():
        malicious_count = sum(
            1 for p in malicious_dir.glob(f"malicious__{scenario_id}__*")
            if p.exists() and p.is_file()
        )

    return {
        "benign_count": benign_count,
        "malicious_count": malicious_count,
        "total": benign_count + malicious_count,
    }


def get_scenario_status(scenario_id: str) -> dict:
    attack_card = scenario_attack_card_path(scenario_id)
    attack_case = scenario_attack_case_path(scenario_id)
    defense_card = scenario_defense_card_path(scenario_id)

    card_data = load_attack_card_yaml(scenario_id)
    target = card_data.get("target", {}) if isinstance(card_data, dict) else {}
    target_app = target.get("app", "")

    sample_stat = count_samples_for_scenario(scenario_id)

    return {
        "scenario_id": scenario_id,
        "target_app": target_app,
        "recommended_gateway_url": infer_gateway_url_for_scenario(scenario_id),
        "attack_card_exists": attack_card.exists(),
        "attack_card_path": str(attack_card),
        "attack_case_exists": attack_case.exists(),
        "attack_case_path": str(attack_case),
        "defense_card_exists": defense_card.exists(),
        "defense_card_path": str(defense_card),
        **sample_stat,
    }

def build_scenario_matrix(rows: list[dict]) -> list[dict]:
    stat = defaultdict(lambda: {
        "scenario_id": "",
        "total": 0,
        "tp": 0,
        "fp": 0,
        "fn": 0,
        "tn": 0,
        "rule_hit_count": 0,
        "flag_hit_count": 0,
        "top_rules_counter": Counter(),
    })

    for row in rows:
        scenario_id = row.get("scenario_id") or "unknown"
        label = (row.get("label") or "").lower()
        verdict = (row.get("gateway_verdict") or "").upper()

        true_is_mal = (label == "malicious")
        pred_is_mal = (verdict == "BLOCK")

        s = stat[scenario_id]
        s["scenario_id"] = scenario_id
        s["total"] += 1

        if true_is_mal and pred_is_mal:
            s["tp"] += 1
        elif (not true_is_mal) and pred_is_mal:
            s["fp"] += 1
        elif (not true_is_mal) and (not pred_is_mal):
            s["tn"] += 1
        elif true_is_mal and (not pred_is_mal):
            s["fn"] += 1

        reasons = (row.get("reasons") or "").split(";")
        for r in reasons:
            r = r.strip()
            if not r:
                continue
            if r.startswith("rule:"):
                s["rule_hit_count"] += 1
                s["top_rules_counter"][r] += 1
            elif r.startswith("flag:"):
                s["flag_hit_count"] += 1

    result = []
    for _, s in stat.items():
        top_rules = [k for k, _ in s["top_rules_counter"].most_common(3)]
        result.append({
            "scenario_id": s["scenario_id"],
            "total": s["total"],
            "tp": s["tp"],
            "fp": s["fp"],
            "fn": s["fn"],
            "tn": s["tn"],
            "rule_hit_count": s["rule_hit_count"],
            "flag_hit_count": s["flag_hit_count"],
            "top_rules": top_rules,
        })

    result.sort(key=lambda x: x["scenario_id"])
    return result

def build_temp_dataset_for_scenario(scenario_id: str) -> list[str]:
    """
    为某个 scenario_id 构造临时评测目录，只包含该场景的 benign / malicious 文件样本。
    这里显式跳过目录、软链接异常项和损坏路径，避免 copy2 抛出 IsADirectoryError。
    """
    import shutil

    src_benign = WORKSPACE_ROOT / "dataset" / "benign"
    src_malicious = WORKSPACE_ROOT / "dataset" / "malicious"

    temp_root = WORKSPACE_ROOT / "dataset" / "_tmp_eval" / scenario_id
    benign_dir = temp_root / "benign"
    malicious_dir = temp_root / "malicious"

    if temp_root.exists():
        shutil.rmtree(temp_root)

    benign_dir.mkdir(parents=True, exist_ok=True)
    malicious_dir.mkdir(parents=True, exist_ok=True)

    def safe_copy_matching(src_dir: Path, dst_dir: Path, pattern: str) -> None:
        if not src_dir.exists():
            return

        for p in src_dir.glob(pattern):
            try:
                # 只复制“真实文件”
                if not p.exists():
                    logger.warning(f"[TMP-EVAL] skip missing path: {p}")
                    continue
                if not p.is_file():
                    logger.warning(f"[TMP-EVAL] skip non-file path: {p}")
                    continue

                dst = dst_dir / p.name
                shutil.copy2(p, dst)

            except Exception as e:
                logger.warning(f"[TMP-EVAL] failed to copy {p}: {e}")
                continue

    safe_copy_matching(src_benign, benign_dir, f"benign__{scenario_id}__*")
    safe_copy_matching(src_malicious, malicious_dir, f"malicious__{scenario_id}__*")

    return [str(benign_dir), str(malicious_dir)]


# =========================================================
# FastAPI 应用
# =========================================================
app = FastAPI(
    title="Upload Gateway",
    description="上传安全网关（规则 + CDR + ClamAV + defense_card）",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
async def startup_load_defense_profiles():
    refresh_defense_profiles_if_needed(force=True)


# =========================================================
# 上传接口
# =========================================================
@app.post("/gateway/upload")
async def gateway_upload(
    request: Request,
    file: UploadFile = File(...),
):
    """
    网关本地上传入口：
    - 做安全检查（基线规则 + defense_card 场景规则）
    - 允许则将文件（CDR 后）保存到网关本地 /app/uploads
    - 不与后端联动，主要用于调试和基线实验
    """
    client_ip = request.client.host if request.client else "unknown"
    src_app = request.query_params.get("src", "unknown")

    scenario_id = request.headers.get("X-Scenario-ID")
    refresh_defense_profiles_if_needed()
    logger.debug(f"[UPLOAD] src_app={src_app}, scenario_id={scenario_id}")

    filename = file.filename
    raw = await file.read()

    http_ct = file.content_type or request.headers.get("Content-Type", "")
    logger.debug(f"[UPLOAD] filename={filename}, http_ct={http_ct}, size={len(raw)}")

    info = evaluate_file(raw, filename)

    try:
        info = apply_defense_profile(info, http_ct, scenario_id)
    except Exception as e:
        logger.exception(f"[UPLOAD] apply_defense_profile top-level error: {e}")
        reasons = list(info.get("reasons") or [])
        reasons.append(f"defense_profile_error_top:{e}")
        info["reasons"] = reasons

    verdict = info["verdict"]
    reasons = info["reasons"]
    sanitized = info["sanitized"]

    saved_path = ""
    if verdict == "ALLOW":
        save_name = f"{datetime.utcnow().strftime('%Y%m%d%H%M%S')}_{filename}"
        path = UPLOAD_DIR / save_name
        with path.open("wb") as f:
            f.write(sanitized)
        saved_path = str(path)

    reasons_for_log = list(reasons)
    if scenario_id:
        reasons_for_log.append(f"scenario_id={scenario_id}")

    log_event(
        client_ip=client_ip,
        src_app=src_app,
        filename=filename,
        saved_path=saved_path,
        size_bytes=info["size_bytes"],
        ext=info["ext"],
        mime_sniff=info["mime_sniff"],
        magic_desc=info["magic_desc"],
        verdict=verdict,
        reasons=";".join(reasons_for_log),
        clamav_result=info["clamav_result"],
    )

    return JSONResponse(
        {
            "ok": verdict == "ALLOW",
            "verdict": verdict,
            "reasons": reasons,
            "clamav": info["clamav_result"],
            "saved_path": saved_path,
            "scenario_id": scenario_id,
            "http_content_type": http_ct,
        }
    )

@app.post("/gateway/proxy-upload")
async def gateway_proxy_upload(
    request: Request,
    backend: str,
    file: UploadFile = File(...),
):
    """
    代理上传入口：先在网关做（基线 + defense_card）检查，再转发到后端 vuln-api。
    """
    try:
        if backend not in BACKENDS:
            return JSONResponse(
                {"ok": False, "verdict": "ERROR", "reasons": [f"unknown_backend:{backend}"]},
                status_code=400,
            )

        client_ip = request.client.host if request.client else "unknown"
        src_app = request.query_params.get("src", backend)
        scenario_id = request.headers.get("X-Scenario-ID")
        refresh_defense_profiles_if_needed()

        filename = file.filename
        raw = await file.read()
        http_ct = file.content_type or request.headers.get("Content-Type", "")

        info = evaluate_file(raw, filename)

        try:
            info = apply_defense_profile(info, http_ct, scenario_id)
        except Exception as e:
            logger.exception(f"[PROXY] apply_defense_profile error: {e}")
            reasons = list(info.get("reasons") or [])
            reasons.append(f"defense_profile_error_top:{e}")
            info["reasons"] = reasons

        verdict = info["verdict"]
        reasons = list(info["reasons"])
        sanitized = info["sanitized"]

        backend_status = None
        backend_resp = None

        if verdict == "ALLOW":
            target = BACKENDS[backend]
            try:
                files = {
                    "file": (
                        filename,
                        sanitized,
                        info["mime_sniff"] or "application/octet-stream",
                    )
                }
                r = requests.post(target, files=files, timeout=15)
                backend_status = r.status_code
                try:
                    backend_resp = r.json()
                except Exception:
                    backend_resp = {"raw": r.text}
            except Exception as e:
                logger.exception(f"[PROXY] backend request failed: {e}")
                backend_status = -1
                backend_resp = {"error": str(e)}
                verdict = "ERROR"
                reasons.append("backend_error")

        saved_path = ""

        log_event(
            client_ip=client_ip,
            src_app=src_app,
            filename=filename,
            saved_path=saved_path,
            size_bytes=info["size_bytes"],
            ext=info["ext"],
            mime_sniff=info["mime_sniff"],
            magic_desc=info["magic_desc"],
            verdict=verdict,
            reasons=";".join(
                reasons + [f"backend={backend}", f"backend_status={backend_status}"]
            ),
            clamav_result=f"{info['clamav_result']} resp={backend_resp}",
        )

        return JSONResponse(
            {
                "ok": verdict == "ALLOW",
                "verdict": verdict,
                "reasons": reasons,
                "clamav": info["clamav_result"],
                "backend": backend,
                "backend_status": backend_status,
                "backend_resp": backend_resp,
                "scenario_id": scenario_id,
                "http_content_type": http_ct,
            }
        )

    except Exception as e:
        logger.exception(f"[PROXY] top-level error: {e}")
        return JSONResponse(
            {
                "ok": False,
                "verdict": "ERROR",
                "reasons": [f"proxy_upload_internal_error:{e}"],
            },
            status_code=500,
        )


# =========================================================
# 管理接口：defense cards
# =========================================================
@app.post("/gateway/admin/reload-defense-cards")
async def reload_defense_cards():
    try:
        refresh_defense_profiles_if_needed(force=True)
        return JSONResponse(
            {
                "ok": True,
                "loaded_profiles": list(DEFENSE_PROFILES.keys()),
                "count": len(DEFENSE_PROFILES),
                "last_reload_ts": DEFENSE_LAST_RELOAD_TS,
            }
        )
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=500)


@app.get("/gateway/admin/defense-cards/status")
async def defense_cards_status():
    refresh_defense_profiles_if_needed()
    return {
        "ok": True,
        "count": len(DEFENSE_PROFILES),
        "loaded_profiles": list(DEFENSE_PROFILES.keys()),
        "last_reload_ts": DEFENSE_LAST_RELOAD_TS,
        "cards_dir": str(DEFENSE_CARDS_DIR),
    }


@app.get("/gateway/admin/scenarios/{scenario_id}/status")
async def scenario_status(scenario_id: str):
    return {"ok": True, "item": get_scenario_status(scenario_id)}

# =========================================================
# 管理接口：服务状态 / 总览
# =========================================================
@app.get("/gateway/admin/services/status")
async def services_status():
    refresh_defense_profiles_if_needed()
    return {
        "ok": True,
        "gateway": {"ok": True, "message": "gateway running"},
        "db": check_db_status(),
        "clamav": check_clamav_status(),
        "defense_profiles_count": len(DEFENSE_PROFILES),
        "loaded_profiles": list(DEFENSE_PROFILES.keys()),
    }


@app.get("/gateway/admin/overview")
async def dashboard_overview():
    refresh_defense_profiles_if_needed()

    csv_files = list_eval_csv_files()
    latest_run = build_run_summary_from_path(csv_files[0]) if csv_files else None
    latest_rows = read_eval_rows(csv_files[0]) if csv_files else []

    return {
        "ok": True,
        "services": {
            "gateway": {"ok": True, "message": "gateway running"},
            "db": check_db_status(),
            "clamav": check_clamav_status(),
        },
        "defense_profiles_count": len(DEFENSE_PROFILES),
        "loaded_profiles": list(DEFENSE_PROFILES.keys()),
        "latest_run": latest_run,
        "latest_reason_counts": build_reason_counts(latest_rows),
        "recent_upload_logs": query_recent_upload_logs(limit=20),
    }


# =========================================================
# 管理接口：历史 runs / 明细
# =========================================================
@app.get("/gateway/admin/runs")
async def dashboard_runs():
    try:
        csv_files = list_eval_csv_files()
        runs = []

        for p in csv_files:
            try:
                runs.append(build_run_summary_from_path(p))
            except Exception as e:
                logger.exception(f"[RUNS] failed to summarize {p}: {e}")

        return {"ok": True, "runs": runs}
    except Exception as e:
        logger.exception(f"[RUNS] dashboard_runs failed: {e}")
        return JSONResponse(
            {"ok": False, "error": f"dashboard_runs failed: {e}"},
            status_code=500,
        )


@app.get("/gateway/admin/runs/{run_id}")
async def dashboard_run_detail(run_id: str):
    csv_path = EVAL_RESULTS_DIR / f"{run_id}.csv"
    if not csv_path.exists():
        return JSONResponse({"ok": False, "error": "run not found"}, status_code=404)

    rows = read_eval_rows(csv_path)
    return {
        "ok": True,
        "summary": build_run_summary_from_path(csv_path),
        "scenario_breakdown": build_scenario_breakdown(rows),
        "reason_counts": build_reason_counts(rows),
        "rows": rows,
    }

@app.get("/gateway/admin/runs/{run_id}/matrix")
async def dashboard_run_matrix(run_id: str):
    try:
        csv_path = EVAL_RESULTS_DIR / f"{run_id}.csv"
        if not csv_path.exists():
            return JSONResponse({"ok": False, "error": "run not found"}, status_code=404)

        rows = read_eval_rows(csv_path)
        matrix = build_scenario_matrix(rows)

        return {
            "ok": True,
            "run_id": run_id,
            "matrix": matrix,
        }
    except Exception as e:
        logger.exception(f"[RUNS] dashboard_run_matrix failed for {run_id}: {e}")
        return JSONResponse(
            {"ok": False, "error": f"dashboard_run_matrix failed: {e}"},
            status_code=500,
        )

@app.get("/gateway/admin/upload-logs")
async def dashboard_upload_logs(limit: int = 100):
    return {"ok": True, "rows": query_recent_upload_logs(limit=limit)}


# =========================================================
# 管理接口：卡片中心
# =========================================================
@app.get("/gateway/admin/cards/attack")
async def dashboard_attack_cards():
    return {"ok": True, "items": list_yaml_docs(ATTACK_CARDS_DIR, include_content=True)}


@app.get("/gateway/admin/cards/attack-cases")
async def dashboard_attack_cases():
    return {"ok": True, "items": list_yaml_docs(ATTACK_CASES_DIR, include_content=True)}


@app.get("/gateway/admin/cards/defense")
async def dashboard_defense_cards():
    refresh_defense_profiles_if_needed()
    return {"ok": True, "items": list_yaml_docs(DEFENSE_CARDS_DIR, include_content=True)}

@app.get("/gateway/admin/scenarios")
async def list_scenarios():
    items = list_yaml_docs(ATTACK_CARDS_DIR, include_content=False)
    scenarios = []

    for item in items:
        sid = item.get("scenario_id")
        if not sid:
            continue
        scenarios.append({
            "scenario_id": sid,
            "title": item.get("title") or sid,
            "filename": item.get("filename"),
            **get_scenario_status(sid),
        })

    return {"ok": True, "items": scenarios}

@app.get("/gateway/admin/scenarios/{scenario_id}/status")
async def scenario_status(scenario_id: str):
    return {"ok": True, "item": get_scenario_status(scenario_id)}

@app.post("/gateway/admin/cards/defense/save")
async def save_defense_card(req: DefenseCardSaveRequest):
    filename = req.filename.strip()

    if not filename.endswith("-defense.yaml"):
        return JSONResponse(
            {"ok": False, "error": "filename must end with -defense.yaml"},
            status_code=400,
        )

    try:
        parsed = yaml.safe_load(req.content)
        if not isinstance(parsed, dict):
            return JSONResponse(
                {"ok": False, "error": "content must be a YAML dict"},
                status_code=400,
            )
    except Exception as e:
        return JSONResponse(
            {"ok": False, "error": f"invalid yaml: {e}"},
            status_code=400,
        )

    target = DEFENSE_CARDS_DIR / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(req.content, encoding="utf-8")

    refresh_defense_profiles_if_needed(force=True)

    return {
        "ok": True,
        "saved_file": filename,
        "loaded_profiles": list(DEFENSE_PROFILES.keys()),
        "count": len(DEFENSE_PROFILES),
    }


# =========================================================
# 管理接口：一键运行评测
# =========================================================
@app.post("/gateway/admin/run-eval")
async def run_eval(req: EvalRunRequest):
    """
    运行一轮评测：
    - 默认跑整个数据集
    - 如果传 scenario_id，则只跑该场景样本
    - 并根据攻击卡自动选择 upload / proxy-upload
    """
    try:
        dataset_args = req.datasets

        effective_gateway_url = req.gateway_url
        if req.scenario_id:
            dataset_args = build_temp_dataset_for_scenario(req.scenario_id)
            effective_gateway_url = infer_gateway_url_for_scenario(
                req.scenario_id,
                req.gateway_url,
            )

        cmd = [
            "python",
            str(EVAL_SCRIPT),
            "--mode",
            req.mode,
            "--source",
            req.source,
            "--gateway-url",
            effective_gateway_url,
        ]

        if dataset_args:
            cmd += ["--datasets", *dataset_args]

        result = await run_cmd_async(
            cmd,
            cwd=str(WORKSPACE_ROOT),
            timeout=1800,
        )

        return {
            **result,
            "effective_gateway_url": effective_gateway_url,
            "latest_runs": [build_run_summary_from_path(p) for p in list_eval_csv_files()[:5]],
        }

    except Exception as e:
        logger.exception(f"[RUN-EVAL] failed: {e}")
        return JSONResponse(
            {"ok": False, "error": f"run_eval failed: {e}"},
            status_code=500,
        )


@app.post("/gateway/admin/workflows/generate-attack-case")
async def workflow_generate_attack_case(req: ScenarioActionRequest):
    scenario_id = req.scenario_id.strip()

    cmd = [
        "python",
        str(ATTACK_CASE_GENERATOR_SCRIPT),
        "--scenario-id",
        scenario_id,
    ]

    result = await run_cmd_async(cmd, cwd=WORKSPACE_ROOT)

    return {
        **result,
        "scenario_status": get_scenario_status(scenario_id),
    }


@app.post("/gateway/admin/workflows/generate-samples")
async def workflow_generate_samples(req: ScenarioActionRequest):
    scenario_id = req.scenario_id.strip()
    case_path = scenario_attack_case_path(scenario_id)

    cmd = [
        "python",
        str(SAMPLE_GENERATOR_SCRIPT),
        str(case_path),
    ]

    result = await run_cmd_async(cmd, cwd=WORKSPACE_ROOT)

    return {
        **result,
        "scenario_status": get_scenario_status(scenario_id),
    }


@app.post("/gateway/admin/workflows/generate-defense-card")
async def workflow_generate_defense_card(req: ScenarioActionRequest):
    scenario_id = req.scenario_id.strip()

    cmd = [
        "python",
        str(DEFENSE_GENERATOR_SCRIPT),
        "--attack-card",
        str(scenario_attack_card_path(scenario_id)),
        "--attack-case",
        str(scenario_attack_case_path(scenario_id)),
        "--output",
        str(scenario_defense_card_path(scenario_id)),
    ]

    result = await run_cmd_async(cmd, cwd=WORKSPACE_ROOT)
    refresh_defense_profiles_if_needed(force=True)

    return {
        **result,
        "loaded_profiles": list(DEFENSE_PROFILES.keys()),
        "scenario_status": get_scenario_status(scenario_id),
    }

@app.post("/gateway/admin/workflows/full-pipeline")
async def workflow_full_pipeline(req: FullPipelineRequest):
    scenario_id = req.scenario_id.strip()
    steps = []

    # 1. 生成 attack case
    step1 = await run_cmd_async(
        [
            "python",
            str(ATTACK_CASE_GENERATOR_SCRIPT),
            "--scenario-id",
            scenario_id,
        ],
        cwd=WORKSPACE_ROOT,
    )
    step1["step"] = "generate_attack_case"
    steps.append(step1)
    if not step1["ok"]:
        return {
            "ok": False,
            "steps": steps,
            "scenario_status": get_scenario_status(scenario_id),
        }

    # 2. 生成样本
    step2 = await run_cmd_async(
        [
            "python",
            str(SAMPLE_GENERATOR_SCRIPT),
            str(scenario_attack_case_path(scenario_id)),
        ],
        cwd=WORKSPACE_ROOT,
    )
    step2["step"] = "generate_samples"
    steps.append(step2)
    if not step2["ok"]:
        return {
            "ok": False,
            "steps": steps,
            "scenario_status": get_scenario_status(scenario_id),
        }

    # 3. 生成 defense card
    step3 = await run_cmd_async(
        [
            "python",
            str(DEFENSE_GENERATOR_SCRIPT),
            "--attack-card",
            str(scenario_attack_card_path(scenario_id)),
            "--attack-case",
            str(scenario_attack_case_path(scenario_id)),
            "--output",
            str(scenario_defense_card_path(scenario_id)),
        ],
        cwd=WORKSPACE_ROOT,
    )
    step3["step"] = "generate_defense_card"
    steps.append(step3)
    if not step3["ok"]:
        return {
            "ok": False,
            "steps": steps,
            "scenario_status": get_scenario_status(scenario_id),
        }

    refresh_defense_profiles_if_needed(force=True)

    # 4. 跑评测（只跑当前 scenario）
    before = {p.name for p in list_eval_csv_files()}

    eval_req = EvalRunRequest(
        mode=req.mode,
        source=req.source,
        gateway_url=req.gateway_url,
        scenario_id=scenario_id,
    )

    effective_gateway_url = infer_gateway_url_for_scenario(
    scenario_id,
    req.gateway_url,
)
    dataset_args = build_temp_dataset_for_scenario(scenario_id)

    step4 = await run_cmd_async(
        [
            "python",
            str(EVAL_SCRIPT),
            "--mode",
            req.mode,
            "--source",
            req.source,
            "--gateway-url",
            effective_gateway_url,
            "--datasets",
            *dataset_args,
        ],
        cwd=WORKSPACE_ROOT,
        timeout=1800,
    )
    step4["effective_gateway_url"] = effective_gateway_url
    step4["step"] = "run_eval"
    steps.append(step4)

    after_files = list_eval_csv_files()
    newest_run = None
    for p in after_files:
        if p.name not in before:
            newest_run = p
            break
    if newest_run is None and after_files:
        newest_run = after_files[0]

    run_summary = build_run_summary_from_path(newest_run) if newest_run else None

    return {
        "ok": all(step["ok"] for step in steps),
        "steps": steps,
        "scenario_status": get_scenario_status(scenario_id),
        "run_summary": run_summary,
        "loaded_profiles": list(DEFENSE_PROFILES.keys()),
    }


# =========================================================
# Root
# =========================================================
@app.get("/")
async def root():
    return {
        "msg": (
            "Upload Gateway running. "
            "POST /gateway/upload?src=xxx or "
            "/gateway/proxy-upload?backend=vuln-api&src=xxx with form-data 'file'."
        )
    }