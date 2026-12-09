"""LLM client：OpenAI 相容介面，雲端（OpenAI）與本地（Ollama）以設定切換。

切換方式：改 config.toml 的 profile 一行，或設環境變數 VT_PROFILE=local。
雲端金鑰只從環境變數 OPENAI_API_KEY 讀，不寫進任何檔案。
"""

import json
import os
import time
import tomllib
from dataclasses import dataclass
from pathlib import Path

from openai import OpenAI

CONFIG = Path("config.toml")


@dataclass(frozen=True)
class Usage:
    prompt_tokens: int
    completion_tokens: int
    seconds: float
    model: str


def load_config() -> dict:
    """讀目前 profile 的 {base_url, model}；VT_PROFILE 優先於檔案裡的 profile。"""
    cfg = tomllib.loads(CONFIG.read_text(encoding="utf-8"))
    name = os.environ.get("VT_PROFILE") or cfg.get("profile", "cloud")
    if name not in cfg:
        raise ValueError(f"config.toml 沒有 profile「{name}」")
    return cfg[name]


def _client(cfg: dict) -> OpenAI:
    key = os.environ.get("OPENAI_API_KEY")
    if not key:
        if "api.openai.com" in cfg["base_url"]:
            raise RuntimeError("雲端模式需要環境變數 OPENAI_API_KEY（或改用 VT_PROFILE=local）")
        key = "ollama"  # 本地 Ollama 不檢查金鑰，但 SDK 要求有值
    # 本地模型偶爾卡住不回：120 秒逾時、重試 1 次，交給 run_all 改走固定順序
    return OpenAI(base_url=cfg["base_url"], api_key=key, timeout=120, max_retries=1)


def _call(**kwargs) -> tuple[object, Usage]:
    cfg = load_config()
    start = time.perf_counter()
    if "reasoning_effort" in cfg:  # 推理模型才設；gpt-6.1-terra 在 chat completions 帶工具時只接受 "none"
        kwargs["reasoning_effort"] = cfg["reasoning_effort"]
    resp = _client(cfg).chat.completions.create(model=cfg["model"], **kwargs)
    u = resp.usage
    usage = Usage(getattr(u, "prompt_tokens", 0) or 0, getattr(u, "completion_tokens", 0) or 0,
                  time.perf_counter() - start, cfg["model"])
    return resp.choices[0].message, usage


def _add(a: Usage, b: Usage) -> Usage:
    return Usage(a.prompt_tokens + b.prompt_tokens, a.completion_tokens + b.completion_tokens,
                 a.seconds + b.seconds, a.model)


def chat_json(system: str, user: str, schema_hint: str) -> tuple[dict, Usage]:
    """要求回傳 JSON 物件；格式不對重試 1 次，再錯就 raise ValueError。"""
    messages = [{"role": "system", "content": f"{system}\n\n只回傳一個 JSON 物件，格式：{schema_hint}"},
                {"role": "user", "content": user}]
    total = None
    for _ in range(2):
        msg, usage = _call(messages=messages, response_format={"type": "json_object"}, temperature=0)
        total = usage if total is None else _add(total, usage)
        try:
            data = json.loads(msg.content or "")
            if isinstance(data, dict):
                return data, total
        except json.JSONDecodeError:
            pass
    raise ValueError(f"模型連續兩次沒有回傳 JSON 物件：{(msg.content or '')[:200]}")


def chat_tools(messages: list[dict], tools: list[dict]) -> tuple[dict, Usage]:
    """supervisor 用：給工具清單，回傳 assistant message（含 tool_calls 或文字）。"""
    msg, usage = _call(messages=messages, tools=tools, temperature=0)
    return msg.model_dump(exclude_none=True), usage
