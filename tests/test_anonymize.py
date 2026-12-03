"""Author-chosen names must not reach the LLM; API names, literals and the original state must stay."""
import json

import pytest

from llm_layer.anonymize import anonymize_functions, is_author_name
from llm_layer.client import LLMResult
from llm_layer.nodes import run_reverser
from llm_layer.types import FunctionInfo
from state import AgentState

CODE = '''
void backup_files(char *target_dir,int param_2)

{
  char *safe_path;
  int iVar1;

  safe_path = "backup_files /home";  /* backup_files */
  iVar1 = unlink(target_dir);
  g_cfg->backup_files = wipe_all(safe_path);
  secret_key = 1;
}
'''


def _fn(offset="0x401000", name="backup_files", code=CODE, **kw):
    return FunctionInfo(offset=offset, name=name, c_code=code, **kw)


def test_names_are_replaced_and_behavior_is_kept():
    fn = _fn()
    callee = _fn("0x402000", "wipe_all", "")
    [out] = anonymize_functions([fn], [fn, callee], {"": {
        "secret_key": "DAT_00404000", "backup_files": "FUN_00401000", "wipe_all": "FUN_00402000"}})
    assert out.name == "FUN_00401000"
    for gone in ("wipe_all", "target_dir", "safe_path", "secret_key"):
        assert gone not in out.c_code
    assert "void FUN_00401000(char *VAR_1,int param_2)" in out.c_code
    assert "FUN_00402000(VAR_2)" in out.c_code and "DAT_00404000 = 1" in out.c_code
    assert "unlink(VAR_1)" in out.c_code                      # API call is behavior
    assert '"backup_files /home";  /* FUN_00401000 */' in out.c_code  # literal kept, comment rewritten
    assert "g_cfg->backup_files" in out.c_code                # struct field
    assert fn.c_code == CODE and fn.name == "backup_files"    # input not mutated


def test_members_use_their_own_names():
    a = _fn("a.dll!0x1000", "a.dll!run_me", "void run_me(void)\n{\n  run_me();\n}")
    b = _fn("b.dll!0x2000", "b.dll!run_me", "void run_me(void)\n{\n  run_me();\n}")
    out = anonymize_functions([a, b])
    assert out[0].name == "a.dll!FUN_00001000" and "FUN_00001000();" in out[0].c_code
    assert out[1].name == "b.dll!FUN_00002000" and "FUN_00002000();" in out[1].c_code


@pytest.mark.parametrize("name", ["FUN_00401000", "entry", "main", "_init", "strlen", "connect", "execve", "a::b", ""])
def test_generic_standard_and_qualified_names_are_kept(name):
    assert is_author_name(name) is False


def test_library_and_dotnet_functions_are_kept():
    lib = _fn(name="helper", code="helper();", is_library=True)
    net = _fn("0x6000001", "Ns.Tool::Backup", "void Backup() { Backup(); }")
    assert anonymize_functions([lib, net]) == [lib, net]


class _Client:
    def __init__(self):
        self.prompts = []

    def chat(self, messages, json_mode=True, temperature=0.0, max_tokens=None):
        self.prompts.append(json.dumps(messages))
        return LLMResult(json.dumps({"summary": "deletes a file", "suspicious": False, "confidence": "high",
                                     "behaviors": [], "claims": []}))


@pytest.mark.parametrize("flag, visible", [("1", False), ("0", True)])
def test_names_reach_the_prompt_only_when_disabled(monkeypatch, flag, visible):
    monkeypatch.setenv("CROWBAR_LLM_ANONYMIZE", flag)
    code = "void steal_credentials(void)\n{\n  unlink(p);\n}"
    state = AgentState.model_validate({"file_path": "x", "source_code": [
        {"offset": "0x401000", "name": "steal_credentials", "c_code": code}]})
    client = _Client()
    out = run_reverser(state, client=client)
    assert ("steal_credentials" in "".join(client.prompts)) is visible
    assert out["source_code"][0].name == "steal_credentials" and out["source_code"][0].c_code == code


def test_statements_and_numbers_are_not_declarations():
    code = "void f(char *param_1)\n\n{\n  strcpy(buf,param_1,0x20);\n  return value;\n}"
    [out] = anonymize_functions([_fn(name="FUN_00401000", code=code)])
    assert out.c_code == code


def test_locals_of_stripped_functions_keep_api_prototype_names():
    code = "void FUN_00401000(void)\n\n{\n  HMODULE hModule;\n\n  hModule = LoadLibraryA(x);\n}"
    [out] = anonymize_functions([_fn(name="FUN_00401000", code=code)])
    assert out.c_code == code
