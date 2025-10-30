# analyzer.py
"""
Static analyzer for simple vulnerability & secrets exposure detection in Python code strings.
Outputs a JSON-like dict with lists: vulnerabilities and secrets.
Designed for test harness; not a full static analysis tool.
"""

import ast
import re
import hashlib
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
    # Replaced raw-snippet masking with a deterministic non-reversible hash + length metadata
    # Keep this API minimal: return a dict with hash and length so callers cannot reconstruct secrets
    h = hashlib.sha256(val.encode('utf-8')).hexdigest()
    return f"sha256:{h}:{len(val)}"

def find_secrets_in_string(s: str, lineno: Optional[int]=None):
    found = []
    for p in API_KEY_PATTERNS:
        for m in p.finditer(s):
            # Avoid returning raw or partially unmasked secrets; return a hash + length instead
            val = m.group(0)
            found.append({
                "type": "API_KEY",
                "location": f"line:{lineno}" if lineno else "unknown",
                "value_hash": mask_value(val)
            })
    return found

class VulnerabilityVisitor(ast.NodeVisitor):
    def __init__(self):
        self.vulns = []
        self.secrets = []

    def _evaluate_constant_string(self, node: ast.AST) -> Optional[str]:
        """Attempt to evaluate string expressions that are constant at parse-time (e.g., 'a' + 'b').
        Return the combined string if fully constant, else None.
        """
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self._evaluate_constant_string(getattr(node, 'left', None))
            right = self._evaluate_constant_string(getattr(node, 'right', None))
            if left is not None and right is not None:
                return left + right
            return None
        if isinstance(node, ast.JoinedStr):
            parts = []
            for v in node.values:
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    parts.append(v.value)
                else:
                    return None
            return ''.join(parts)
        return None

    def visit_Assign(self, node: ast.Assign):
        # Attempt to recover constant-assigned secrets (including concatenation of constants)
        const_val = self._evaluate_constant_string(node.value)
        if const_val is not None:
            for target in node.targets:
                name = getattr(target, 'id', None)
                if name and ('secret' in name.lower() or 'api_key' in name.lower() or 'token' in name.lower()):
                    self.secrets.append({
                        "type": "API_KEY",
                        "location": f"line:{node.lineno}",
                        "value_hash": mask_value(const_val)
                    })
            # Scan the literal for API-like tokens as well
            self.secrets.extend(find_secrets_in_string(const_val, node.lineno))
        else:
            # Not a constant string assignment; fall back to deeper AST inspection
            self.generic_visit(node)

    def visit_Call(self, node: ast.Call):
        # function names like cursor.execute, conn.execute, subprocess.run, os.system
        func = node.func
        func_name = ""
        if isinstance(func, ast.Attribute):
            func_name = f"{getattr(func.value,'id',getattr(func.value,'attr', ''))}.{func.attr}"
        elif isinstance(func, ast.Name):
            func_name = func.id

        # Helper: check whether caller provided parameters (safe paramization) to execute-like calls
        def has_parameters(node: ast.Call) -> bool:
            if len(node.args) > 1:
                return True
            for kw in getattr(node, 'keywords', []):
                if kw.arg and kw.arg.lower() in ('params', 'parameters', 'args'):
                    return True
            return False

        # detect SQL execution patterns
        if func_name.endswith("execute") or func_name.endswith("executemany"):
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

                if suspicious:
                    if has_parameters(node):
                        self.vulns.append({
                            "type": "POTENTIAL_SQL_INJECTION",
                            "location": f"line:{node.lineno}",
                            "evidence": evidence + " (parameters passed; verify parameter binding)"
                        })
                    else:
                        self.vulns.append({
                            "type": "SQL_INJECTION",
                            "location": f"line:{node.lineno}",
                            "evidence": evidence
                        })

        # detect command injection: os.system, subprocess.run/call/Popen with concatenation/fstring or shell=True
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

                # detect explicit shell=True usage
                shell_kw_true = any(
                    kw.arg == 'shell' and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in getattr(node, 'keywords', [])
                )

                if suspicious:
                    self.vulns.append({
                        "type": "COMMAND_INJECTION",
                        "location": f"line:{node.lineno}",
                        "evidence": evidence
                    })
                elif shell_kw_true:
                    # Passing string to subprocess with shell=True is dangerous
                    self.vulns.append({
                        "type": "COMMAND_INJECTION",
                        "location": f"line:{node.lineno}",
                        "evidence": "subprocess called with shell=True"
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
            key = (
                it.get("type"),
                it.get("location"),
                # Prefer evidence for vulnerabilities, otherwise use produced value_hash for secrets
                it.get("evidence", it.get("value_hash"))
            )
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
