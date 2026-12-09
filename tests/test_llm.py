from types import SimpleNamespace

import pytest

from vuln_triage import llm

CONFIG = """
profile = "cloud"
[cloud]
base_url = "https://api.openai.com/v1"
model = "gpt-test"
[local]
base_url = "http://localhost:11434/v1"
model = "qwen-test"
"""


class FakeMessage:
    def __init__(self, content=None, tool_calls=None):
        self.content, self.tool_calls = content, tool_calls

    def model_dump(self, exclude_none=False):
        d = {"role": "assistant", "content": self.content, "tool_calls": self.tool_calls}
        return {k: v for k, v in d.items() if v is not None} if exclude_none else d


class FakeOpenAI:
    """依序回傳預先排好的訊息，並記錄每次呼叫的參數。"""

    replies: list = []
    calls: list = []
    init_kwargs: dict = {}

    def __init__(self, **kwargs):
        FakeOpenAI.init_kwargs = kwargs
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **kwargs):
        FakeOpenAI.calls.append(kwargs)
        msg = FakeOpenAI.replies.pop(0)
        usage = SimpleNamespace(prompt_tokens=10, completion_tokens=5)
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)], usage=usage)


@pytest.fixture
def fake(tmp_path, monkeypatch):
    cfg = tmp_path / "config.toml"
    cfg.write_text(CONFIG, encoding="utf-8")
    monkeypatch.setattr(llm, "CONFIG", cfg)
    monkeypatch.setattr(llm, "OpenAI", FakeOpenAI)
    monkeypatch.delenv("VT_PROFILE", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    FakeOpenAI.replies, FakeOpenAI.calls = [], []
    return FakeOpenAI


def test_default_profile_is_cloud(fake):
    assert llm.load_config() == {"base_url": "https://api.openai.com/v1", "model": "gpt-test"}


def test_env_switches_to_local(fake, monkeypatch):
    monkeypatch.setenv("VT_PROFILE", "local")
    assert llm.load_config()["base_url"] == "http://localhost:11434/v1"


def test_unknown_profile_raises(fake, monkeypatch):
    monkeypatch.setenv("VT_PROFILE", "nope")
    with pytest.raises(ValueError, match="nope"):
        llm.load_config()


def test_local_does_not_need_openai_key(fake, monkeypatch):
    monkeypatch.setenv("VT_PROFILE", "local")
    monkeypatch.delenv("OPENAI_API_KEY")
    fake.replies = [FakeMessage('{"ok": true}')]
    llm.chat_json("sys", "user", "{ok: bool}")
    assert fake.init_kwargs["base_url"] == "http://localhost:11434/v1"


def test_cloud_without_key_raises(fake, monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY")
    with pytest.raises(RuntimeError, match="OPENAI_API_KEY"):
        llm.chat_json("sys", "user", "{}")


def test_chat_json_parses_and_reports_usage(fake):
    fake.replies = [FakeMessage('{"level": "高"}')]
    data, usage = llm.chat_json("sys", "user", '{"level": str}')
    assert data == {"level": "高"}
    assert (usage.prompt_tokens, usage.completion_tokens, usage.model) == (10, 5, "gpt-test")
    assert usage.seconds >= 0
    assert fake.calls[0]["response_format"] == {"type": "json_object"}
    assert '{"level": str}' in fake.calls[0]["messages"][0]["content"]


def test_chat_json_retries_once_on_bad_json(fake):
    fake.replies = [FakeMessage("不是 JSON"), FakeMessage('{"a": 1}')]
    data, usage = llm.chat_json("sys", "user", "{}")
    assert data == {"a": 1} and len(fake.calls) == 2
    assert usage.prompt_tokens == 20  # 兩次呼叫都算進成本


def test_chat_json_raises_after_two_bad_replies(fake):
    fake.replies = [FakeMessage("壞"), FakeMessage("還是壞")]
    with pytest.raises(ValueError):
        llm.chat_json("sys", "user", "{}")


def test_chat_json_rejects_non_object(fake):
    fake.replies = [FakeMessage("[1, 2]"), FakeMessage("[3]")]
    with pytest.raises(ValueError):
        llm.chat_json("sys", "user", "{}")


def test_chat_tools_passes_tools_and_returns_tool_calls(fake):
    calls = [{"id": "c1", "type": "function", "function": {"name": "finish", "arguments": "{}"}}]
    fake.replies = [FakeMessage(None, calls)]
    tools = [{"type": "function", "function": {"name": "finish", "parameters": {"type": "object"}}}]
    msg, usage = llm.chat_tools([{"role": "user", "content": "hi"}], tools)
    assert fake.calls[0]["tools"] == tools
    assert msg["tool_calls"] == calls and msg["role"] == "assistant"
    assert usage.completion_tokens == 5


def test_prompt_examples_do_not_name_inventory_products():
    """範例若用到清單裡的產品，小模型會把範例當答案（實測曾讓 Win2022 被多報 8 次）。"""
    from vuln_triage import prompts
    from vuln_triage.assets import load_assets
    from vuln_triage.cpe import fields
    text = prompts.MATCH_SYSTEM + prompts.REVIEW_SYSTEM + prompts.CLASSIFY_SYSTEM + prompts.SUPERVISOR_SYSTEM
    for a in load_assets():
        assert fields(a.cpe)[2] not in text, a.id
    assert "Win2022" not in text and "SharePoint" not in text
