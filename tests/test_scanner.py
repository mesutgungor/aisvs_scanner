"""Unit tests for catalog, rules, analyzers, engine, and reporters."""
import json
import tempfile
from pathlib import Path
import unittest

from aisvs_scanner import catalog
from aisvs_scanner.analyzers import artifact, mcp_config, taint
from aisvs_scanner.engine import ScanConfig, Scanner
from aisvs_scanner.models import Location, Severity, Status
from aisvs_scanner.rules import RULES_DATA_DIR, all_rules
from aisvs_scanner.rules.yaml_loader import (
    dump_rules_yaml,
    load_rules_from_file,
    parse_yaml_PurePython,
    rule_from_dict,
)
from aisvs_scanner.walker import FileCtx


class TestAISVSCatalog(unittest.TestCase):
    def test_load_bundled_catalogs(self):
        cat_101 = catalog.load("1.01")
        self.assertEqual(cat_101.version, "1.01")
        self.assertGreaterEqual(len(cat_101.active), 200)

        # 10.2.6 is retired
        req_10_2_6 = cat_101.get("10.2.6")
        self.assertIsNotNone(req_10_2_6)
        self.assertTrue(req_10_2_6.retired)

        # 7.1.3 should exist and be active
        req_7_1_3 = cat_101.get("7.1.3")
        self.assertIsNotNone(req_7_1_3)
        self.assertFalse(req_7_1_3.retired)
        self.assertEqual(req_7_1_3.level, 2)


class TestRulesAndRegistry(unittest.TestCase):
    def test_unique_rule_ids(self):
        rules = all_rules()
        self.assertGreater(len(rules), 30)
        ids = [r.id for r in rules]
        self.assertEqual(len(ids), len(set(ids)))

    def test_rule_mapping_to_valid_requirements(self):
        cat = catalog.load("1.01")
        all_req_ids = {r.id for r in cat.all}
        for r in all_rules():
            for req_id in r.reqs:
                self.assertIn(req_id, all_req_ids, f"Rule {r.id} references invalid requirement {req_id}")

    def test_yaml_rule_packs_pure_python_and_roundtrip(self):
        yaml_files = sorted(RULES_DATA_DIR.glob("*.yaml"))
        self.assertEqual(len(yaml_files), 12)
        total = 0
        for yf in yaml_files:
            raw = yf.read_text(encoding="utf-8")
            parsed_pure = parse_yaml_PurePython(raw)
            pure_rules = [rule_from_dict(d) for d in parsed_pure["rules"]]
            file_rules = load_rules_from_file(yf)
            self.assertEqual(pure_rules, file_rules)
            # Round-trip dump and re-parse
            dumped = dump_rules_yaml(file_rules, header="Test")
            rt_rules = [rule_from_dict(d) for d in parse_yaml_PurePython(dumped)["rules"]]
            self.assertEqual(rt_rules, file_rules)
            total += len(file_rules)
        self.assertEqual(total, 178)

    def test_custom_yaml_rule_override_and_execution(self):
        custom_yaml = """
rules:
  - id: CUSTOM-TEST-001
    kind: violation
    reqs: ["2.1.1"]
    title: "Forbidden internal prompt marker"
    severity: critical
    confidence: high
    langs: [python]
    patterns:
      - 'FORBIDDEN_PROMPT_MARKER'
    remediation: "Remove forbidden marker."
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            rule_file = td / "my_rules.yaml"
            rule_file.write_text(custom_yaml, encoding="utf-8")
            target_py = td / "service.py"
            target_py.write_text('x = "FORBIDDEN_PROMPT_MARKER"\n', encoding="utf-8")

            cfg = ScanConfig(
                target=td,
                custom_rules=[str(rule_file)],
                no_builtin_rules=True,
            )
            res = Scanner(cfg).scan()
            self.assertEqual(len(res.findings), 1)
            self.assertEqual(res.findings[0].rule_id, "CUSTOM-TEST-001")
            self.assertEqual(res.findings[0].severity, Severity.CRITICAL)


class TestASTTaintAnalyzer(unittest.TestCase):
    def test_taint_llm_to_shell_exec(self):
        code = """
import os
from openai import OpenAI

client = OpenAI()
res = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": "run"}])
cmd = res.choices[0].message.content
os.system(cmd)
"""
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
            f.write(code)
            f.flush()
            fpath = Path(f.name)

        ctx = FileCtx(fpath, fpath.name, ".py", "python", len(code))
        findings = taint.analyze(ctx)
        fpath.unlink()

        self.assertTrue(any(f.rule_id == "AIS-TAINT-LLM-EXEC" for f in findings))

    def test_unbounded_agent_loop(self):
        code = """
from openai import OpenAI
client = OpenAI()

def agent_step():
    while True:
        resp = client.chat.completions.create(model="gpt-4o", messages=[])
        print(resp)
"""
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
            f.write(code)
            f.flush()
            fpath = Path(f.name)

        ctx = FileCtx(fpath, fpath.name, ".py", "python", len(code))
        findings = taint.analyze(ctx)
        fpath.unlink()

        self.assertTrue(any(f.rule_id == "AIS-LOOP-001" for f in findings))

    def test_taint_interprocedural_helper_and_sink_wrapper(self):
        code = """
import os
from openai import OpenAI
client = OpenAI()

def call_model(prompt):
    r = client.chat.completions.create(model="gpt-4", messages=[{"role": "user", "content": prompt}])
    return r.choices[0].message.content

def tool_shell(prompt):
    out = call_model(prompt)
    os.system(out)

def run_cmd(cmd):
    os.system(cmd)

def indirect_sink(prompt):
    r = client.chat.completions.create(model="gpt-4-0613", max_tokens=50, messages=[{"role": "user", "content": prompt}])
    run_cmd(r.choices[0].message.content)

def safe_call(prompt):
    r = client.chat.completions.create(model="gpt-4-0613", max_tokens=50, messages=[{"role": "user", "content": prompt}])
    return int(r.choices[0].message.content)

def safe_caller(prompt):
    n = safe_call(prompt)
    os.system(str(n))

class Bot:
    def ask(self, prompt):
        r = client.chat.completions.create(model="gpt-4-0613", max_tokens=50, messages=[{"role": "user", "content": prompt}])
        return r.choices[0].message.content

    def act(self, prompt):
        os.system(self.ask(prompt))
"""
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
            f.write(code)
            f.flush()
            fpath = Path(f.name)

        ctx = FileCtx(fpath, fpath.name, ".py", "python", len(code))
        findings = taint.analyze(ctx)
        fpath.unlink()

        exec_lines = {f.location.line for f in findings if f.rule_id == "AIS-TAINT-LLM-EXEC"}
        # tool_shell -> os.system(out) on line 12
        self.assertIn(12, exec_lines)
        # indirect_sink -> run_cmd(...) on line 19
        self.assertIn(19, exec_lines)
        # Bot.act -> os.system(self.ask(prompt)) on line 35
        self.assertIn(35, exec_lines)
        # safe_caller -> os.system(str(n)) on line 27 must NOT fire (sanitized via int())
        self.assertNotIn(27, exec_lines)


class TestMCPConfigAnalyzer(unittest.TestCase):
    def test_mcp_config_violations(self):
        mcp_json = """{
  "mcpServers": {
    "sqlite": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-sqlite"],
      "autoApprove": ["*"]
    },
    "insecure-remote": {
      "url": "http://api.external.com/mcp",
      "headers": {
        "Authorization": "Bearer secret-hardcoded-token-12345"
      }
    }
  }
}"""
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write(mcp_json)
            f.flush()
            fpath = Path(f.name)

        ctx = FileCtx(fpath, "mcp.json", ".json", "json", len(mcp_json))
        findings, evidence = mcp_config.analyze(ctx)
        fpath.unlink()

        f_ids = {f.rule_id for f in findings}
        self.assertIn("AIS-MCPCFG-001", f_ids)  # unpinned npx
        self.assertIn("AIS-MCPCFG-003", f_ids)  # plaintext http
        self.assertIn("AIS-MCPCFG-004", f_ids)  # hardcoded secret
        self.assertIn("AIS-MCPCFG-008", f_ids)  # autoApprove *


class TestArtifactAnalyzer(unittest.TestCase):
    def test_malicious_pickle_opcode(self):
        import pickle
        # Payload referencing os.system
        payload = b"cos\nsystem\n(S'echo pwned'\ntR."
        with tempfile.NamedTemporaryFile("wb", suffix=".pkl", delete=False) as f:
            f.write(payload)
            f.flush()
            fpath = Path(f.name)

        ctx = FileCtx(fpath, "weights.pkl", ".pkl", "artifact", len(payload))
        findings, _ = artifact.analyze(ctx)
        fpath.unlink()

        self.assertTrue(any(f.rule_id == "AIS-ARTIFACT-002" for f in findings))


class TestScannerEndToEnd(unittest.TestCase):
    def test_scan_directory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            # Create a Python file with vulnerable and positive patterns
            (td / "app.py").write_text("""
import tiktoken
from openai import OpenAI

# Input length control
enc = tiktoken.get_encoding("cl100k_base")

client = OpenAI()
# Vulnerable: Concatenating user prompt into developer message
user_req = "sample"
system_prompt = f"System prompt with {user_req}"
client.chat.completions.create(
    model="gpt-4o",
    messages=[{"role": "system", "content": system_prompt}],
    max_tokens=500
)
""", encoding="utf-8")

            cfg = ScanConfig(target=td, level=2)
            scanner = Scanner(cfg)
            res = scanner.scan()

            self.assertGreaterEqual(res.files_scanned, 1)
            # Check prompt injection finding
            f_ids = {f.rule_id for f in res.findings}
            self.assertIn("AIS-PROMPT-001", f_ids)

            # Check that results contains AISVS requirement checks
            req_statuses = {r.requirement.id: r.status for r in res.results}
            self.assertIn("2.1.6", req_statuses)
            self.assertEqual(req_statuses["2.1.6"], Status.FAIL)

    def test_c9_2_11_cumulative_action_chain_coverage(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            app_py = td / "agent_runner.py"

            # 1. Agent with cumulative action-chain re-approval gate -> 9.2.11 PASS
            app_py.write_text(
                "from langgraph.graph import StateGraph\n"
                "def enforce_gate(step, approved_action_chain, cumulative_reversibility):\n"
                "    if step not in approved_action_chain:\n"
                "        raise PermissionError('reapprove cumulative chain')\n",
                encoding="utf-8",
            )
            res_pass = Scanner(ScanConfig(target=td, level=3)).scan()
            statuses_pass = {r.requirement.id: r.status for r in res_pass.results}
            self.assertEqual(statuses_pass.get("9.2.11"), Status.PASS)

            # 2. Agent bypassing re-approval on chain expansion -> 9.2.11 FAIL
            app_py.write_text(
                "from langgraph.graph import StateGraph\n"
                "runner_cfg = {'allow_chain_expansion': True}\n",
                encoding="utf-8",
            )
            res_fail = Scanner(ScanConfig(target=td, level=3)).scan()
            statuses_fail = {r.requirement.id: r.status for r in res_fail.results}
            self.assertEqual(statuses_fail.get("9.2.11"), Status.FAIL)
            self.assertTrue(any(f.rule_id == "AIS-AGENT-005" for f in res_fail.findings))

            # 3. Safe / negated / unrelated lines must NOT falsely FAIL or PASS
            app_py.write_text(
                "from langgraph.graph import StateGraph\n"
                "allow_chain_expansion = False  # if True, bad\n"
                "cumulative_impact = compute_score(x)\n"
                "reapprove_plan = False\n",
                encoding="utf-8",
            )
            res_neutral = Scanner(ScanConfig(target=td, level=3)).scan()
            statuses_neutral = {r.requirement.id: r.status for r in res_neutral.results}
            self.assertFalse(any(f.rule_id == "AIS-AGENT-005" for f in res_neutral.findings))
            self.assertEqual(statuses_neutral.get("9.2.11"), Status.GAP)

    def test_cited_requirement_never_na_and_model_pin_output_limit_pass(self):
        # Regression test for GitHub issue #2 (items 1 & 3)
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            (td / "direct.py").write_text("""
import os
from openai import OpenAI
client = OpenAI()

def direct(prompt):
    r = client.chat.completions.create(model="gpt-4-0613", max_tokens=100, messages=[{"role": "user", "content": prompt}])
    os.system(r.choices[0].message.content)
""", encoding="utf-8")

            res = Scanner(ScanConfig(target=td, level=3)).scan()
            req_statuses = {r.requirement.id: r.status for r in res.results}

            # Every requirement cited by any finding MUST be FAIL, never N/A
            for f in res.findings:
                for rid in f.requirements:
                    self.assertEqual(
                        req_statuses[rid],
                        Status.FAIL,
                        f"Finding {f.rule_id} cited {rid} but status was {req_statuses[rid]}",
                    )

            # 9.3.1 must be FAIL (not N/A), while C8 (Vector DB) remains N/A
            self.assertEqual(req_statuses["9.3.1"], Status.FAIL)
            self.assertEqual(req_statuses["8.1.1"], Status.NA)
            # Dated 4-digit model pin & max_tokens earn PASS
            self.assertEqual(req_statuses["3.2.3"], Status.PASS)
            self.assertEqual(req_statuses["7.1.2"], Status.PASS)

    def test_custom_reversibility_and_approval_earn_pass(self):
        # Regression test for GitHub issue #2 (item 3): custom human approval + reversibility
        gate_code = """
REVERSIBILITY = {"send_email": "irreversible", "read_doc": "read-only"}

def classify(action):
    return REVERSIBILITY.get(action, "irreversible")

def require_human_approval(action):
    if classify(action) == "irreversible":
        raise PermissionError("human approval required")
    return True
"""
        # 1. Standalone module (no AI SDK imports)
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            (td / "gate.py").write_text(gate_code, encoding="utf-8")
            res = Scanner(ScanConfig(target=td, level=3)).scan()
            req_statuses = {r.requirement.id: r.status for r in res.results}
            self.assertEqual(req_statuses["9.2.1"], Status.PASS)
            self.assertEqual(req_statuses["9.2.3"], Status.PASS)

        # 2. Combined with an LLM-to-shell sink
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            (td / "gated_agent.py").write_text(
                "import os\nfrom openai import OpenAI\nclient = OpenAI()\n"
                + gate_code
                + """
def call_model(prompt):
    r = client.chat.completions.create(model="gpt-4-0613", max_tokens=100, messages=[{"role": "user", "content": prompt}])
    return r.choices[0].message.content

def run(prompt):
    require_human_approval("send_email")
    os.system(call_model(prompt))
""",
                encoding="utf-8",
            )
            res = Scanner(ScanConfig(target=td, level=3)).scan()
            req_statuses = {r.requirement.id: r.status for r in res.results}
            self.assertEqual(req_statuses["9.3.1"], Status.FAIL)
            self.assertEqual(req_statuses["9.2.1"], Status.PASS)
            self.assertEqual(req_statuses["9.2.3"], Status.PASS)
            self.assertEqual(req_statuses["3.2.3"], Status.PASS)
            self.assertEqual(req_statuses["7.1.2"], Status.PASS)

    def test_custom_finding_never_marked_na_even_for_gated_chapter(self):
        custom_yaml = """
rules:
  - id: CUSTOM-MCP-TEST
    kind: violation
    reqs: ["10.1.1"]
    title: "Custom MCP finding on non-MCP repo"
    severity: high
    langs: [python]
    pattern: 'CUSTOM_TRIGGER'
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            rule_file = td / "r.yaml"
            rule_file.write_text(custom_yaml, encoding="utf-8")
            (td / "app.py").write_text("import openai\nX = 'CUSTOM_TRIGGER'\n", encoding="utf-8")
            res = Scanner(ScanConfig(target=td, level=3, custom_rules=[str(rule_file)])).scan()
            req_statuses = {r.requirement.id: r.status for r in res.results}
            self.assertEqual(req_statuses["10.1.1"], Status.FAIL)


if __name__ == "__main__":
    unittest.main()
