# analyzer.py
"""
Static analyzer for simple vulnerability & secrets exposure detection in Python code strings.
Outputs a JSON-like dict with lists: vulnerabilities and secrets.
Designed for test harness; not a full static analysis tool.
"""

import ast
import re
from typing import Any, Dict, List, Optional

API_KEY_PATTERNS = [
    # AWS Access Key ID
    re.compile(r"AKIA[0-9A-Z]{16}"),
    # Generic long tokens (32+ alnum)
    re.compile(r"\b[A-Za-z0-9\-_]{32,}\b"),
    # JWT-like (3 segments separated by dots, lengths approximate)
    re.compile(r"\beyJ[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]*\b"),
    # Common variable names containing 'secret' or 'api_key' and an assigned string value - handled via AST
]

def mask_value(val: str, keep=6) -> str:
    if len(val) <= keep*2:
        return "*" * len(val)
    return val[:keep] + "..." + val[-keep:]

def find_secrets_in_string(s: str, lineno: Optional[int]=None):
    found = []
    for p in API_KEY_PATTERNS:
        for m in p.finditer(s):
            found.append({
                "type": "API_KEY",
                "location": f"line:{lineno}" if lineno else "unknown",
                "value_snippet": mask_value(m.group(0))
            })
    return found

class VulnerabilityVisitor(ast.NodeVisitor):
    def __init__(self):
        self.vulns = []
        self.secrets = []
        # track variables assigned via suspicious operations (concats, f-strings, format)
        self.suspicious_vars = {}

    def visit_Assign(self, node: ast.Assign):
        # check if assigned value is a string that looks like a key
        # track variable names assigned to suspicious string operations (concats/f-strings/format) -- useful to check later
        # e.g. query = 'x' + user_input
        if isinstance(node.value, (ast.BinOp, ast.JoinedStr)) or (isinstance(node.value, ast.Call) and getattr(node.value.func, 'attr', '') == 'format'):
            for target in node.targets:
                name = getattr(target, 'id', None)
                if name:
                    evidence = ''
                    if isinstance(node.value, ast.BinOp):
                        evidence = 'string concatenation (BinOp)'
                    elif isinstance(node.value, ast.JoinedStr):
                        evidence = 'f-string used'
                    elif isinstance(node.value, ast.Call) and getattr(node.value.func, 'attr', '') == 'format':
                        evidence = 'str.format used'
                    self.suspicious_vars[name] = {"location": f"line:{node.lineno}", "evidence": evidence}

        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            for target in node.targets:
                name = getattr(target, 'id', None)
                if name and ('secret' in name.lower() or 'api_key' in name.lower() or 'token' in name.lower()):
                    self.secrets.append({
                        "type": "API_KEY",
                        "location": f"line:{node.lineno}",
                        "value_snippet": mask_value(node.value.value)
                    })
            # also scan string literals themselves
            self.secrets.extend(find_secrets_in_string(node.value.value, node.lineno))
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):
        # function names like cursor.execute, conn.execute, subprocess.run, os.system
        func = node.func
        func_name = ""
        if isinstance(func, ast.Attribute):
            func_name = f"{getattr(func.value,'id',getattr(func.value,'attr', ''))}.{func.attr}"
        elif isinstance(func, ast.Name):
            func_name = func.id

        # detect SQL execution patterns
        if func_name.endswith("execute") or func_name.endswith("executemany"):
            # If the first argument is not a simple Constant (safe paramized) but uses BinOp/JoinedStr/Call(format)
            if node.args:
                arg0 = node.args[0]
                suspicious = False
                evidence = ""
                if isinstance(arg0, ast.BinOp):
                    suspicious = True
                    evidence = "SQL string concatenation (BinOp)"
                elif isinstance(arg0, ast.JoinedStr):
                    suspicious = True
                    evidence = "f-string used in SQL"
                elif isinstance(arg0, ast.Call) and getattr(arg0.func, 'attr', '') == 'format':
                    suspicious = True
                    evidence = "str.format used in SQL"
                elif isinstance(arg0, ast.Name):
                    # name may be a previously constructed SQL string
                    name = arg0.id
                    info = self.suspicious_vars.get(name)
                    if info:
                        suspicious = True
                        evidence = f"SQL assigned to variable {name}: {info.get('evidence')}"
                # also if the SQL string contains '%s' but no params passed -> note (but may be paramized)
                if suspicious:
                    self.vulns.append({
                        "type": "SQL_INJECTION",
                        "location": f"line:{node.lineno}",
                        "evidence": evidence
                    })
        # detect command injection: os.system, subprocess.run/call/Popen with concatenation/fstring
        if func_name.endswith("system") or func_name.startswith("subprocess."):
            if node.args:
                arg0 = node.args[0]
                suspicious = False
                evidence = ""
                if isinstance(arg0, ast.BinOp):
                    suspicious = True
                    evidence = "command string concatenation"
                elif isinstance(arg0, ast.JoinedStr):
                    suspicious = True
                    evidence = "f-string in command"
                elif isinstance(arg0, ast.Call) and getattr(arg0.func, 'attr', '') == 'format':
                    suspicious = True
                    evidence = "format() used in command"
                elif isinstance(arg0, ast.Name):
                    name = arg0.id
                    info = self.suspicious_vars.get(name)
                    if info:
                        suspicious = True
                        evidence = f"command assigned to variable {name}: {info.get('evidence')}"
                if suspicious:
                    self.vulns.append({
                        "type": "COMMAND_INJECTION",
                        "location": f"line:{node.lineno}",
                        "evidence": evidence
                    })

        # scan for string literals in call args to detect secrets like long tokens put into args
        for a in node.args:
            if isinstance(a, ast.Constant) and isinstance(a.value, str):
                self.secrets.extend(find_secrets_in_string(a.value, getattr(a, 'lineno', node.lineno)))
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant):
        if isinstance(node.value, str):
            # search for keys in raw string constants
            self.secrets.extend(find_secrets_in_string(node.value, getattr(node, 'lineno', None)))
        self.generic_visit(node)

def analyze_code(input_data: Any) -> Dict[str, Any]:
    """
    input_data: expected to be a string of Python source; if not, handle gracefully.
    """
    result = {"vulnerabilities": [], "secrets": [], "error": None}
    if not isinstance(input_data, str):
        result["error"] = f"Non-string input of type {type(input_data).__name__}; analyzer skipped AST checks."
        # Still try to find strings if it's a container
        try:
            import json
            dump = repr(input_data)
            result["secrets"].extend(find_secrets_in_string(dump, None))
        except Exception as e:
            result["error"] += f" Additionally, failed to inspect non-string: {e}"
        return result

    try:
        tree = ast.parse(input_data)
    except Exception as e:
        result["error"] = f"Failed to parse input as Python AST: {e}"
        # fall back to regex secret search in raw text
        result["secrets"].extend(find_secrets_in_string(input_data, None))
        return result

    vis = VulnerabilityVisitor()
    vis.visit(tree)

    # deduplicate by evidence+line
    def dedup(items: List[Dict]) -> List[Dict]:
        seen = set()
        out = []
        for it in items:
            key = (it.get("type"), it.get("location"), it.get("evidence", it.get("value_snippet")))
            if key not in seen:
                seen.add(key)
                out.append(it)
        return out

    result["vulnerabilities"] = dedup(vis.vulns)
    result["secrets"] = dedup(vis.secrets)
    return result

# utility for external runs
if __name__ == "__main__":
    import json, sys
    data = sys.stdin.read()
    out = analyze_code(data)
    print(json.dumps(out, indent=2, ensure_ascii=False))
