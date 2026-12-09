import json

import openai
import pytest

from vuln_triage import graph, llm, prompts
from vuln_triage.assets import Asset
from vuln_triage.graph import MAX_STEPS, Ctx, prefilter, run_one
from vuln_triage.rules import Intel

FW = Asset("fw-01", "北區廠 FortiGate 防火牆 7.2", "IT", "internet", 3, "cpe:2.3:o:fortinet:fortios:7.2.4:*:*:*:*:*:*:*")
PLC = Asset("plc-01", "窯爐 PLC", "OT", "isolated", 3, "cpe:2.3:o:siemens:s7_firmware:3.1:*:*:*:*:*:*:*")
FORTI_VULN = {"id": "CVE-T-1", "description": "FortiOS bug", "bucket": "kev_asset",
              "cpe_matches": [{"criteria": "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", "vulnerable": True,
                               "versionEndExcluding": "7.2.5"}]}
OTHER_VULN = {"id": "CVE-T-2", "description": "Other vendor", "bucket": "distractor",
              "cpe_matches": [{"criteria": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", "vulnerable": True}]}
U = llm.Usage(1, 1, 0.0, "fake")


def ctx(in_kev=False):
    intel = {v: Intel(in_kev, "2026-01-01" if in_kev else None, 8.1, 0.1, 0.5) for v in ("CVE-T-1", "CVE-T-2")}
    return Ctx([FW, PLC], intel, 0.5)


class Fake:
    """腳本化的 LLM：supervisor 依序呼叫 plan 裡的工具；各專家依角色回傳排好的答案。"""

    def __init__(self, plan=(), match=None, classify=None, review=None):
        self.plan = list(plan)
        self.replies = {prompts.MATCH_SYSTEM: list(match or [{"affected": ["fw-01"], "version_uncertain": [],
                                                                "evidence": ["FortiGate 7.2 對到 fortios"]}]),
                        prompts.CLASSIFY_SYSTEM: list(classify or [{"level": "中", "reasons": ["CVSS 8.1"]}]),
                        prompts.REVIEW_SYSTEM: list(review or [{"pass": True, "problem": None, "why": "ok"}])}
        self.inputs, self.tool_messages, self.n_json = [], [], 0

    def chat_json(self, system, user, schema):
        self.n_json += 1
        self.inputs.append(user)
        q = self.replies[system]
        return (q.pop(0) if len(q) > 1 else q[0]), U

    def chat_tools(self, messages, tools):
        self.tool_messages = messages
        name, args = self.plan.pop(0) if self.plan else ("finish", {})
        call = {"id": f"c{len(messages)}", "type": "function",
                "function": {"name": name, "arguments": args if isinstance(args, str) else json.dumps(args)}}
        return {"role": "assistant", "tool_calls": [call]}, U


@pytest.fixture
def fake(monkeypatch):
    def install(**kw):
        f = Fake(**kw)
        monkeypatch.setattr(llm, "chat_json", f.chat_json)
        monkeypatch.setattr(llm, "chat_tools", f.chat_tools)
        return f
    return install


FULL = [("match_assets", {"why": "先比對"}), ("lookup_intel", {"why": "查情資"}),
        ("classify", {"why": "分級"}), ("review", {"why": "審查"}), ("finish", {"why": "交卷"})]


def tools_of(r):
    return [t["tool"] for t in r["trajectory"]]


def test_prefilter_matches_vendor_only():
    assert prefilter(FORTI_VULN, [FW, PLC]) == [FW]
    assert prefilter(OTHER_VULN, [FW, PLC]) == []


def test_prefilter_blocks_without_llm(fake):
    f = fake()
    r = run_one(OTHER_VULN, ctx(), use_prefilter=True)
    assert r["level"] == "無關" and r["affected"] == [] and f.n_json == 0
    assert tools_of(r) == ["prefilter"] and r["prefilter"] is True


def test_default_gives_all_assets_to_ai(fake):
    """預設不預篩：干擾題也交給 AI；supervisor 只拿到台數，比對 agent 才看得到全部設備。"""
    f = fake(plan=[("match_assets", {"why": "比對"}), ("finish", {"why": "沒有受影響"})],
             match=[{"affected": [], "version_uncertain": [], "evidence": []}])
    r = run_one(OTHER_VULN, ctx())
    assert r["level"] == "無關" and tools_of(r) == ["match_assets", "finish"] and r["prefilter"] is False
    assert "fw-01" in f.inputs[0] and "plc-01" in f.inputs[0]
    first = f.tool_messages[1]["content"]
    assert "共 2 台" in first and "fw-01" not in first


def test_full_path_agent(fake):
    fake(plan=FULL)
    r = run_one(FORTI_VULN, ctx())
    assert r["level"] == "中" and r["affected"] == ["fw-01"] and not r["fallback"]
    assert tools_of(r) == ["match_assets", "lookup_intel", "classify", "review", "finish"]
    assert r["trajectory"][0]["why"] == "先比對"


def test_no_affected_finishes_early(fake):
    f = fake(plan=[("match_assets", {"why": "比對"}), ("finish", {"why": "沒有受影響"})],
             match=[{"affected": [], "version_uncertain": [], "evidence": []}])
    r = run_one(FORTI_VULN, ctx())
    assert r["level"] == "無關" and tools_of(r) == ["match_assets", "finish"]
    assert f.n_json == 1  # 沒叫分級、審查


def test_finish_before_review_is_rejected(fake):
    fake(plan=[("match_assets", {"why": "a"}), ("lookup_intel", {"why": "b"}), ("classify", {"why": "c"}),
               ("finish", {"why": "想跳過審查"}), ("review", {"why": "被擋，補審查"}), ("finish", {"why": "交卷"})])
    r = run_one(FORTI_VULN, ctx())
    assert tools_of(r) == ["match_assets", "lookup_intel", "classify", "finish", "review", "finish"]
    assert "審查通過" in r["trajectory"][3]["error"]
    assert r["level"] == "中" and not r["fallback"]


def test_review_problem_match_triggers_rematch(fake):
    fake(plan=FULL[:4] + [("match_assets", {"why": "審查說比對錯", "focus": "重看 fw-01"}),
                          ("classify", {"why": "重分級"}), ("review", {"why": "再審"}), ("finish", {"why": "交卷"})],
         review=[{"pass": False, "problem": "match", "why": "設備依據不足"}, {"pass": True, "why": "ok"}])
    r = run_one(FORTI_VULN, ctx())
    assert tools_of(r) == ["match_assets", "lookup_intel", "classify", "review",
                           "match_assets", "classify", "review", "finish"]
    assert r["trajectory"][4]["focus"] == "重看 fw-01"
    assert r["review_log"][0].startswith("不通過（問題在比對）")


DROP = [{"affected": ["fw-01"], "version_uncertain": [], "evidence": ["對到 fortios"]},
        {"affected": [], "version_uncertain": [], "evidence": []}]  # 第二次比對把 fw-01 拿掉
REJECT_MATCH = [{"pass": False, "problem": "match", "why": "設備依據不足"}, {"pass": True, "why": "ok"}]


def test_rematch_cannot_drop_device(fake):
    """重新比對不能直接拿掉先前判為受影響的設備，只能降為版本待確認交人確認（CVE-2026-55040 的教訓）。"""
    f = fake(plan=FULL[:4] + [("match_assets", {"why": "重比"}), ("classify", {"why": "重分級"}),
                              ("review", {"why": "再審"}), ("finish", {"why": "交卷"})],
             match=DROP, review=REJECT_MATCH)
    r = run_one(FORTI_VULN, ctx())
    assert r["affected"] == ["fw-01"] and r["version_uncertain"] == ["fw-01"] and r["level"] == "中"
    assert any("fw-01" in e and "保留" in e for e in r["match_evidence"])
    assert any("程式保留" in m["content"] for m in f.tool_messages if m["role"] == "tool")  # supervisor 看得到


def test_rematch_cannot_drop_device_in_fixed_mode(fake):
    fake(match=DROP, review=REJECT_MATCH)
    r = run_one(FORTI_VULN, ctx(), mode="fixed")
    assert r["affected"] == ["fw-01"] and r["version_uncertain"] == ["fw-01"] and r["level"] == "中"


def test_reviewer_sees_affected_ranges(fake):
    f = fake(plan=FULL)
    run_one(FORTI_VULN, ctx())
    review_input = f.inputs[-1]
    assert "受影響產品與版本範圍" in review_input and "fortios" in review_input and "cpe:2.3" not in review_input


def test_same_match_rejected_twice_goes_to_human(fake):
    """比對重做後結果相同、審查又退比對：程式不再退回，記下疑慮交人確認，避免打轉到備援。"""
    always_reject = [{"pass": False, "problem": "match", "why": "名稱看起來不一樣"}]
    fake(plan=FULL[:4] + [("match_assets", {"why": "重比"}), ("classify", {"why": "重分級"}),
                          ("review", {"why": "再審"}), ("finish", {"why": "交卷"})], review=always_reject)
    r = run_one(FORTI_VULN, ctx())
    assert not r["fallback"] and r["affected"] == ["fw-01"] and r["level"] == "中"
    assert r["trajectory"][-1] == {"tool": "finish", "why": "交卷", "result": {"結果": "已交卷"}}
    assert r["trajectory"][0]["result"]["受影響設備"] == ["fw-01"]  # 每步都記下回報 supervisor 的內容
    assert "比對重做後結果相同" in r["review_log"][-1] and "交人確認" in r["review_log"][-1]


def test_hard_rule_forces_high_in_fixed_mode(fake):
    fake(classify=[{"level": "中", "reasons": ["AI 覺得中"]}])
    r = run_one(FORTI_VULN, ctx(in_kev=True), mode="fixed")
    assert r["level"] == "高"
    assert any("硬條件" in x for x in r["review_log"])


def test_too_many_steps_falls_back(fake):
    fake(plan=[("lookup_intel", {"why": "一直查"})] * (MAX_STEPS + 2))
    r = run_one(FORTI_VULN, ctx())
    assert r["fallback"] and r["level"] == "中" and r["affected"] == ["fw-01"]
    assert "固定順序" in [t["why"] for t in r["trajectory"]]


def test_unknown_tool_falls_back(fake):
    fake(plan=[("hack_the_planet", {"why": "?"})])
    r = run_one(FORTI_VULN, ctx())
    assert r["fallback"] and r["level"] == "中"


def test_extra_and_bad_arguments_tolerated(fake):
    fake(plan=[("match_assets", {"why": "a", "vulnerability_id": "CVE-T-1"}), ("lookup_intel", "不是 JSON"),
               ("classify", {"why": "c"}), ("review", {"why": "d"}), ("finish", {"why": "e"})])
    r = run_one(FORTI_VULN, ctx())
    assert not r["fallback"] and r["level"] == "中"


def test_version_uncertain_is_subset_of_affected(fake):
    fake(plan=FULL, match=[{"affected": [], "version_uncertain": ["fw-01", "not-a-candidate"], "evidence": []}])
    r = run_one(FORTI_VULN, ctx())
    assert r["version_uncertain"] == ["fw-01"] and r["affected"] == ["fw-01"]


def test_no_hidden_fields_reach_llm(fake):
    f = fake(plan=FULL)
    run_one(FORTI_VULN, ctx())
    seen = "\n".join(f.inputs) + json.dumps(f.tool_messages, ensure_ascii=False)
    assert FW.cpe not in seen and PLC.cpe not in seen
    assert "bucket" not in seen and "kev_asset" not in seen


def test_classify_failure_uses_rules(fake):
    fake(classify=[{"level": "超高"}])
    r = run_one(FORTI_VULN, ctx(), mode="fixed")
    assert r["level"] == "中" and any("規則版" in x for x in r["review_log"])


def test_prefilter_never_drops_truth_on_snapshot():
    """真實快照：預篩不可漏掉任何標準答案的受影響設備。"""
    from pathlib import Path

    from vuln_triage.assets import load_assets, truth_affected
    path = Path("data/snapshot/vulns.json")
    if not path.exists():
        pytest.skip("沒有快照")
    assets = load_assets()
    for v in json.loads(path.read_text(encoding="utf-8")):
        cand = {a.id for a in prefilter(v, assets)}
        assert set(truth_affected(v, assets)) <= cand, v["id"]


def test_text_only_reply_is_recorded(fake, monkeypatch):
    f = fake(plan=FULL)
    real = f.chat_tools
    state = {"first": True}

    def chatty(messages, tools):
        if state.pop("first", False):
            return {"role": "assistant", "content": "我想一下"}, llm.Usage(1, 1, 0.0, "fake")
        return real(messages, tools)
    monkeypatch.setattr(llm, "chat_tools", chatty)
    r = run_one(FORTI_VULN, ctx())
    assert r["trajectory"][0]["error"] == "只回文字" and r["level"] == "中"


def _server_error():
    import httpx
    return openai.InternalServerError("prediction aborted, token repeat limit reached",
                                      response=httpx.Response(500, request=httpx.Request("POST", "http://x")), body=None)


def test_server_error_falls_back_to_fixed_and_continues(fake, monkeypatch):
    fake()

    def boom(messages, tools):
        raise _server_error()
    monkeypatch.setattr(llm, "chat_tools", boom)  # supervisor 壞掉，專家 agent 正常
    rows = graph.run_all([FORTI_VULN, OTHER_VULN], ctx())
    assert len(rows) == 2 and rows[0]["level"] == "中" and all(r["fallback"] for r in rows)  # 第一筆出錯不影響第二筆
    assert "模型服務錯誤" in rows[0]["review_log"][0]


def test_server_error_everywhere_records_error_row(fake, monkeypatch):
    fake()

    def boom(*a, **k):
        raise _server_error()
    monkeypatch.setattr(llm, "chat_tools", boom)
    monkeypatch.setattr(llm, "chat_json", boom)
    rows = graph.run_all([FORTI_VULN], ctx())
    assert rows[0]["level"] == "錯誤" and rows[0]["affected"] == []


def test_timeout_also_falls_back(fake, monkeypatch):
    import httpx
    fake()

    def hang(messages, tools):
        raise openai.APITimeoutError(request=httpx.Request("POST", "http://x"))
    monkeypatch.setattr(llm, "chat_tools", hang)
    rows = graph.run_all([FORTI_VULN, OTHER_VULN], ctx())
    assert len(rows) == 2 and all(r["fallback"] for r in rows)


def test_reviewer_sees_epss_threshold(fake):
    """分級理由會引用本批 EPSS 高門檻；審查看不到就會一直退回（雲端 n=156 實測退了 121 次）。"""
    f = fake(plan=FULL)
    run_one(FORTI_VULN, ctx())
    assert "本批EPSS高門檻" in f.inputs[-1] and "說明" in f.inputs[-1]  # 理由提到漏洞類型時審查要能對照


def test_describe_ranges_keeps_every_product():
    """產品多時不能截斷：排在很後面的產品也要讓 AI 看到；同產品合併成一行。"""
    from vuln_triage.graph import describe_ranges
    ms = [{"criteria": f"cpe:2.3:a:v:p{i}:1.0:*:*:*:*:*:*:*", "vulnerable": True} for i in range(60)]
    ms += [{"criteria": "cpe:2.3:o:siemens:x_firmware:*:*:*:*:*:*:*:*", "vulnerable": True, "versionEndExcluding": "2.0"},
           {"criteria": "cpe:2.3:o:siemens:x_firmware:3.0:*:*:*:*:*:*:*", "vulnerable": True}]
    out = describe_ranges({"cpe_matches": ms})
    assert len(out) == 61
    assert out[-1] == "siemens x_firmware：< 2.0、版本 3.0"


def test_human_confirms_high_before_done(fake):
    """demo 網頁的人工確認：判高就暫停，人改等級後才定案，決定記進紀錄與軌跡。"""
    from langgraph.types import Command
    fake(plan=FULL, classify=[{"level": "高", "reasons": ["已列入 KEV"]}])
    g = graph.build(ctx(in_kev=True), human=True)
    cfg = graph.RUN_CONFIG | {"configurable": {"thread_id": "t-high"}}
    g.invoke(graph.init_state(FORTI_VULN), cfg)
    assert g.get_state(cfg).next == ("human",)
    s = g.invoke(Command(resume={"level": "中", "note": "已修補"}), cfg)
    assert not g.get_state(cfg).next and s["level"] == "中"
    assert s["review_log"][-1] == "人確認：AI 判 高，改為 中（已修補）"
    assert s["trajectory"][-1]["tool"] == "human"


def test_human_not_asked_when_not_high(fake):
    fake(plan=FULL)
    g = graph.build(ctx(), human=True)
    cfg = graph.RUN_CONFIG | {"configurable": {"thread_id": "t-mid"}}
    s = g.invoke(graph.init_state(FORTI_VULN), cfg)
    assert not g.get_state(cfg).next and s["level"] == "中"
    assert all(t["tool"] != "human" for t in s["trajectory"])


def test_human_redo_excludes_device_then_confirms(fake):
    """人排除確認不受影響的設備並退回：AI 重比也看不到它、重新分級審查，再停下來等人定案。"""
    from langgraph.types import Command
    redo = [("match_assets", {"why": "依人的意見重比"}), ("classify", {"why": "重分級"}),
            ("review", {"why": "再審"}), ("finish", {"why": "完成"})]
    f = fake(plan=FULL + redo, match=[{"affected": ["fw-01", "plc-01"], "version_uncertain": ["plc-01"],
                                       "evidence": ["兩台都可能"]}], classify=[{"level": "高", "reasons": ["KEV"]}])
    g = graph.build(ctx(in_kev=True), human=True)
    cfg = graph.RUN_CONFIG | {"configurable": {"thread_id": "t-redo"}}
    g.invoke(graph.init_state(FORTI_VULN), cfg)
    assert g.get_state(cfg).next == ("human",)
    g.invoke(Command(resume={"action": "redo", "exclude": ["plc-01"], "note": "PLC 已升級"}), cfg)
    assert g.get_state(cfg).next == ("human",)  # 重做完又停下來等人
    assert "plc-01" not in f.inputs[-3]  # 重比時看不到人排除的設備（倒數第三次是比對）
    assert "PLC 已升級" in json.dumps(f.tool_messages, ensure_ascii=False)  # 人的意見有回到 supervisor
    s = g.invoke(Command(resume={"level": "高", "note": ""}), cfg)
    assert not g.get_state(cfg).next and s["affected"] == ["fw-01"] and s["level"] == "高" and not s["fallback"]
    assert [x for x in s["review_log"] if x.startswith("人")] == ["人退回 AI 重做：排除 plc-01（PLC 已升級）", "人確認：維持 高"]
    assert [t["result"]["人的決定"] for t in s["trajectory"] if t["tool"] == "human"] == ["退回重做", "高"]
