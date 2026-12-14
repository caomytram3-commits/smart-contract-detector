#!/usr/bin/env python3
"""
Smart Contract Vulnerability Detector
Regex-based Pattern Matching + Optional Slither.
This is not a Solidity AST analyzer. Findings require manual verification.
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional

SLITHER_AVAILABLE = False
try:
    from slither.slither import Slither
    SLITHER_AVAILABLE = True
except ImportError:
    pass

try:
    from colorama import init, Fore
    init(autoreset=True)
except ImportError:
    class Fore:
        RED = YELLOW = GREEN = CYAN = WHITE = ""

LABELS = [
    "Safe", "Reentrancy", "Access_Control", "Timestamp",
    "Tx_Origin", "Unchecked_External_Call"
]
SEVERITY = {
    "Reentrancy": "CRITICAL",
    "Access_Control": "HIGH",
    "Unchecked_External_Call": "MEDIUM",
    "Timestamp": "LOW",
    "Tx_Origin": "MEDIUM"
}


# ============================================================
# SOURCE CODE HELPERS
# ============================================================

def remove_comments(code: str) -> str:
    """Remove comments while preserving newlines and quoted strings."""
    if not isinstance(code, str):
        return ""
    out = []
    i = 0
    in_string = False
    quote = ""
    line_comment = False
    block_comment = False

    while i < len(code):
        ch = code[i]
        nxt = code[i + 1] if i + 1 < len(code) else ""

        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < len(code):
                i += 1
                out.append(code[i])
            elif ch == quote:
                in_string = False
                quote = ""
            i += 1
            continue

        if line_comment:
            if ch == "\n":
                out.append("\n")
                line_comment = False
            else:
                out.append(" ")
            i += 1
            continue

        if block_comment:
            if ch == "*" and nxt == "/":
                out.extend((" ", " "))
                block_comment = False
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue

        if ch in ("'", '"'):
            in_string = True
            quote = ch
            out.append(ch)
            i += 1
        elif ch == "/" and nxt == "/":
            out.extend((" ", " "))
            line_comment = True
            i += 2
        elif ch == "/" and nxt == "*":
            out.extend((" ", " "))
            block_comment = True
            i += 2
        else:
            out.append(ch)
            i += 1

    return "".join(out)


def _find_matching_brace(code: str, opening_position: int) -> Optional[int]:
    depth = 0
    in_string = False
    quote = ""
    i = opening_position
    while i < len(code):
        ch = code[i]
        if in_string:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                in_string = False
                quote = ""
        elif ch in ("'", '"'):
            in_string = True
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def extract_functions(code: str) -> List[Dict]:
    """Approximate function extraction; not a full Solidity parser."""
    functions = []
    pattern = re.compile(
        r"\bfunction\s+([A-Za-z_]\w*)\s*\([^)]*\)", re.MULTILINE
    )
    for match in pattern.finditer(code):
        opening = code.find("{", match.end())
        semicolon = code.find(";", match.end())
        if semicolon != -1 and (opening == -1 or semicolon < opening):
            continue
        if opening == -1:
            continue
        closing = _find_matching_brace(code, opening)
        if closing is None:
            continue
        end = closing + 1
        functions.append({
            "name": match.group(1),
            "code": code[match.start():end],
            "start": match.start(),
            "end": end,
            "start_line": code.count("\n", 0, match.start()) + 1,
            "signature": code[match.start():opening]
        })
    return functions


def extract_state_variables(code: str, functions: List[Dict]) -> List[str]:
    masked = list(code)
    for fn in functions:
        for pos in range(fn["start"], fn["end"]):
            if masked[pos] != "\n":
                masked[pos] = " "
    source = "".join(masked)
    pattern = re.compile(
        r"""\b(?:uint(?:8|16|32|64|128|256)?|int(?:8|16|32|64|128|256)?|
        address|bool|string|bytes(?:[1-9]|[12][0-9]|3[0-2])?|
        mapping\s*\([^;]*?\)|[A-Za-z_]\w*)\s+
        (?:(?:public|private|internal|constant|immutable|override)\s+)*
        ([A-Za-z_]\w*)\s*(?:=[^;]*)?;""",
        re.VERBOSE
    )
    result = []
    for match in pattern.finditer(source):
        if match.group(1) not in result:
            result.append(match.group(1))
    return result


# ============================================================
# ACCESS CONTROL HELPERS
# ============================================================

def has_access_control(function_code: str) -> bool:
    modifiers = [
        r"\bonlyOwner\b", r"\bonlyAdmin\b", r"\bonlyRole\s*\(",
        r"\bonlyGovernance\b", r"\bonlyAuthorized\b", r"\bonlyOperator\b",
        r"\bonlyController\b", r"\bonlyMinter\b", r"\bonlyPauser\b",
        r"\bonlyGuardian\b", r"\bonlyWhitelisted\b", r"\bonlyAllowed\b"
    ]
    if any(re.search(p, function_code, re.IGNORECASE) for p in modifiers):
        return True

    checks = [
        r"\bhasRole\s*\(", r"\b_checkRole\s*\(", r"\b_checkOwner\s*\(",
        r"\b_isAuthorized\s*\(", r"\bisAuthorized\s*\(", r"\bisOwner\s*\(",
        r"\bisAdmin\s*\(", r"\bisWhitelisted\s*\(", r"\bisAllowed\s*\(",
        r"\bsuper\s*\.\s*(?:grantRole|revokeRole|renounceRole)\s*\(",
        r"\brequire\s*\([^;]*\bmsg\.sender\s*==\s*[^;]*(?:owner|admin|authorized|controller|guardian|operator)\b",
        r"\brequire\s*\([^;]*\b(?:owner|admin|authorized|controller|guardian|operator)\s*==\s*msg\.sender\b",
        r"\brequire\s*\([^;]*\b_msgSender\s*\(\s*\)\s*==\s*[^;]*(?:owner|admin|authorized|controller|guardian|operator)\b",
        r"\brequire\s*\([^;]*\b(?:owner|admin|authorized|controller|guardian|operator)\s*==\s*_msgSender\s*\(\s*\)",
        r"\bif\s*\([^)]*(?:msg\.sender|_msgSender\s*\(\))[^)]*(?:owner|admin|authorized|controller|guardian|operator)[^)]*\)\s*\{\s*revert\b",
        r"\brequire\s*\(\s*authorized\s*\[\s*msg\.sender\s*\]",
        r"\brequire\s*\(\s*isAuthorized\s*\("
    ]
    return any(
        re.search(p, function_code, re.IGNORECASE | re.DOTALL)
        for p in checks
    )


def make_finding(vuln_type: str, severity: str, line: int, snippet: str,
                 description: str, cwe: str, confidence: str = "80%") -> Dict:
    return {
        "type": vuln_type, "severity": severity, "line": int(line),
        "code_snippet": snippet.strip(), "description": description,
        "cwe": cwe, "confidence": confidence, "detector": "Pattern-Based"
    }


# ============================================================
# PATTERN DETECTOR
# ============================================================

class PatternDetector:
    EXTERNAL_CALL = re.compile(
        r"""\.\s*(?:call|delegatecall|staticcall)\s*
        (?:(?:\.\s*(?:value|gas)\s*\([^)]*\)\s*)*)
        (?:\{[^{}]*\}\s*\(|\()""",
        re.IGNORECASE | re.VERBOSE
    )

    PRIVILEGED_FUNCTIONS = re.compile(
        r"""(?:set\w*|change\w*|add\w*|remove\w*|block\w*|pause\w*|
        unpause\w*|withdraw\w*|mint\w*|burn\w*|upgrade\w*|grant\w*|
        revoke\w*|transferOwnership|renounceOwnership|selfdestruct\w*|
        rescue\w*|recover\w*|sweep\w*)""",
        re.IGNORECASE | re.VERBOSE
    )

    @staticmethod
    def _line_number(code: str, position: int) -> int:
        return code.count("\n", 0, position) + 1

    @staticmethod
    def _get_snippet(lines: List[str], line_number: int) -> str:
        return lines[line_number - 1].strip() if 1 <= line_number <= len(lines) else ""

    @classmethod
    def _detect_reentrancy(cls, code, lines, functions, state_variables):
        findings = []
        if not state_variables:
            return findings
        for fn in functions:
            body = fn["code"]
            if re.search(r"\bnonReentrant\b|\block\s*=\s*true\b", body, re.I):
                continue
            for call in cls.EXTERNAL_CALL.finditer(body):
                after = body[call.end():]
                update = None
                for var in state_variables:
                    pat = re.compile(
                        r"\b" + re.escape(var) +
                        r"\b(?:\s*\[[^\]]+\])?\s*(?:\+\+|--|\+=|-=|\*=|/=|=)"
                    )
                    candidate = pat.search(after)
                    if candidate and (update is None or candidate.start() < update.start()):
                        update = candidate
                if update is None:
                    continue
                pos = fn["start"] + call.start()
                line = cls._line_number(code, pos)
                findings.append(make_finding(
                    "Reentrancy", "CRITICAL", line, cls._get_snippet(lines, line),
                    "An external call occurs before a subsequent state-variable update. This ordering may expose the function to reentrancy. Manual verification is required.",
                    "CWE-841", "85%"
                ))
        return findings

    @classmethod
    def _detect_access_control(cls, code, lines, functions):
        findings = []
        contract_match = re.search(r"\bcontract\s+([A-Za-z_]\w*)", code)
        contract_name = contract_match.group(1) if contract_match else None
        pragma_match = re.search(r"\bpragma\s+solidity\s+([^;]+);", code)
        legacy = False
        if pragma_match:
            ver = re.search(r"0\.(\d+)\.(\d+)", pragma_match.group(1))
            if ver:
                legacy = int(ver.group(1)) < 5

        for fn in functions:
            name, sig, body = fn["name"], fn["signature"], fn["code"]
            if not re.search(r"\b(public|external)\b", sig, re.I):
                continue

            # Solidity < 0.5: case-mismatched contract-name function can be
            # a callable pseudo-constructor.
            if (
                legacy and contract_name and name.lower() == contract_name.lower()
                and name != contract_name
                and re.search(r"\b(?:owner|admin)\s*=\s*msg\.sender\b", body, re.I)
            ):
                line = fn["start_line"]
                findings.append(make_finding(
                    "Access_Control", "HIGH", line, cls._get_snippet(lines, line),
                    "Potential incorrect constructor name in legacy Solidity. This public function resembles the contract name but differs in capitalization and assigns ownership to msg.sender; anyone may be able to take ownership.",
                    "CWE-118", "95%"
                ))
                continue

            # SWC-124-style unsafe public dynamic-array length decrement.
            decrement = re.search(r"\b[A-Za-z_]\w*\s*\.\s*length\s*--", body)
            vacuous = re.search(
                r"\brequire\s*\(\s*0\s*<=\s*[A-Za-z_]\w*\s*\.\s*length\s*\)",
                body, re.I | re.S
            )
            if decrement and vacuous:
                pos = fn["start"] + decrement.start()
                line = cls._line_number(code, pos)
                findings.append(make_finding(
                    "Access_Control", "HIGH", line, cls._get_snippet(lines, line),
                    "Public function decreases a dynamic array length after a vacuous unsigned-integer check. The condition does not prevent underflow, allowing unauthorized callers to modify contract storage.",
                    "CWE-284", "90%"
                ))
                continue

            if not cls.PRIVILEGED_FUNCTIONS.fullmatch(name):
                continue
            if has_access_control(body):
                continue
            line = fn["start_line"]
            findings.append(make_finding(
                "Access_Control", "HIGH", line, cls._get_snippet(lines, line),
                "Potentially privileged public/external function does not contain a recognized access-control mechanism.",
                "CWE-284", "80%"
            ))
        return findings

    @classmethod
    def _detect_unchecked_call(cls, code, lines, functions):
        findings = []
        for fn in functions:
            body = fn["code"]
            for match in cls.EXTERNAL_CALL.finditer(body):
                before, after = body[:match.start()], body[match.end():]
                assigned = None
                assignment_patterns = [
                    r"\(\s*bool\s+([A-Za-z_]\w*)\s*(?:,[^)]*)?\)\s*=\s*$",
                    r"\bbool\s+([A-Za-z_]\w*)\s*=\s*$"
                ]
                for pat in assignment_patterns:
                    found = re.search(pat, before[-250:], re.S)
                    if found:
                        assigned = found.group(1)
                        break
                inline_checked = bool(re.search(
                    r"\b(?:require|assert|if)\s*\([^;{}]{0,200}$",
                    before[-250:], re.I | re.S
                ))
                checked = False
                if assigned:
                    var = re.escape(assigned)
                    following = after[:500]
                    patterns = [
                        rf"\brequire\s*\(\s*!?\s*{var}\b",
                        rf"\bassert\s*\(\s*!?\s*{var}\b",
                        rf"\bif\s*\(\s*!?\s*{var}\b",
                        rf"\brequire\s*\(\s*{var}\s*==\s*true\b",
                        rf"\brequire\s*\(\s*{var}\s*!=\s*false\b",
                        rf"\b{var}\s*\|\|", rf"!\s*{var}\s*&&"
                    ]
                    checked = any(re.search(p, following, re.I) for p in patterns)
                if inline_checked or checked:
                    continue
                pos = fn["start"] + match.start()
                line = cls._line_number(code, pos)
                findings.append(make_finding(
                    "Unchecked_External_Call", "MEDIUM", line,
                    cls._get_snippet(lines, line),
                    "External call return value may not be checked. Verify that the call success status is handled correctly.",
                    "CWE-252", "85%"
                ))
        return findings

    @classmethod
    def _detect_timestamp(cls, code, lines):
        findings = []
        timestamp = re.compile(r"\bblock\s*\.\s*timestamp\b|\bnow\b", re.I)
        comparison = re.compile(
            r"(?:>=|<=|==|!=|(?<![=!<>])>(?!=)|(?<![=!<>])<(?!=))"
        )
        functions = extract_functions(code)

        # Match one semicolon-terminated expression at a time, including
        # multi-line return expressions.
        for statement_match in re.finditer(r"[^;]*;", code, re.S):
            statement = statement_match.group(0)
            tm = timestamp.search(statement)
            if not tm or not comparison.search(statement):
                continue

            absolute_pos = statement_match.start() + tm.start()
            containing = next(
                (fn for fn in functions if fn["start"] <= absolute_pos < fn["end"]),
                None
            )

            # Avoid flagging private/internal utility comparisons as standalone
            # timestamp vulnerabilities. This heuristic can miss a risky
            # private helper called by an external function; call-graph/AST
            # analysis is needed to resolve that accurately.
            if containing is None:
                continue
            if re.search(r"\b(?:private|internal)\b", containing["signature"], re.I):
                continue

            line = cls._line_number(code, absolute_pos)
            findings.append(make_finding(
                "Timestamp", "LOW", line, cls._get_snippet(lines, line),
                "block.timestamp or now participates in a comparison in an externally accessible function. Timestamp manipulation may affect time-dependent contract logic. Manual verification is required.",
                "CWE-829", "80%"
            ))
        return findings

    @classmethod
    def _detect_tx_origin(cls, code, lines):
        findings = []
        for line_no, line in enumerate(lines, 1):
            if not re.search(r"\btx\s*\.\s*origin\b", line, re.I):
                continue
            comparison = bool(re.search(r"(?:==|!=)", line))
            auth_context = bool(re.search(
                r"\b(require|assert|if|onlyOwner|authorized|owner|admin|role)\b",
                line, re.I
            ))
            if not (comparison and auth_context):
                continue
            findings.append(make_finding(
                "Tx_Origin", "MEDIUM", line_no, line,
                "tx.origin is used in an authorization or comparison condition. Using tx.origin for access control may expose the contract to phishing attacks.",
                "CWE-346", "90%"
            ))
        return findings

    @classmethod
    def detect(cls, code: str) -> List[Dict]:
        if not isinstance(code, str) or not code.strip():
            return []
        clean = remove_comments(code)
        lines = clean.splitlines()
        functions = extract_functions(clean)
        state_vars = extract_state_variables(clean, functions)
        findings = []
        findings.extend(cls._detect_reentrancy(clean, lines, functions, state_vars))
        findings.extend(cls._detect_access_control(clean, lines, functions))
        findings.extend(cls._detect_unchecked_call(clean, lines, functions))
        findings.extend(cls._detect_timestamp(clean, lines))
        findings.extend(cls._detect_tx_origin(clean, lines))

        unique = []
        seen = set()
        for item in findings:
            key = (item["type"], item["line"])
            if key not in seen:
                seen.add(key)
                unique.append(item)
        return sorted(unique, key=lambda x: (x["line"], x["type"]))


# ============================================================
# SLITHER DETECTOR
# ============================================================

class SlitherDetector:
    """Optional Slither static analysis integration."""

    @staticmethod
    def analyze(file_path: str) -> List[Dict]:
        if not SLITHER_AVAILABLE:
            return []
        findings = []
        try:
            slither = Slither(file_path)
            for detector_name, results in slither.detector_results.items():
                for result in results:
                    mapping = result.get("source_mapping", {})
                    source_lines = mapping.get("lines", [])
                    line = source_lines[0] if source_lines else 0
                    findings.append({
                        "type": result.get("check", detector_name),
                        "severity": result.get("impact", "Unknown").upper(),
                        "line": line,
                        "code_snippet": result.get("description", ""),
                        "description": result.get("description", ""),
                        "cwe": "N/A",
                        "confidence": result.get("confidence", "Medium"),
                        "detector": "Slither"
                    })
        except Exception as error:
            print(f"{Fore.YELLOW}[!] Slither analysis error: {error}")
        return findings


# ============================================================
# MAIN DETECTOR
# ============================================================

class SmartContractDetector:
    """Main detector combining Pattern Matching and optional Slither."""

    def __init__(self, use_slither: bool = True):
        self.use_slither = use_slither and SLITHER_AVAILABLE

    def analyze_file(self, filepath: str) -> Optional[Dict]:
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as file:
                return self.analyze(file.read(), filepath)
        except FileNotFoundError:
            print(f"{Fore.RED}[!] File not found: {filepath}")
            return None
        except Exception as error:
            print(f"{Fore.RED}[!] Error reading file: {error}")
            return None

    def analyze(self, code: str, filename: str = "contract.sol") -> Dict:
        clean = remove_comments(code)
        results = {
            "filename": filename,
            "scan_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "author": "Harshanandhan Reddy Gajulapalli",
            "vulnerabilities": PatternDetector.detect(code),
            "stats": {
                "total_lines": len(code.splitlines()),
                "functions": len(extract_functions(clean))
            }
        }

        if self.use_slither and filename and os.path.isfile(filename):
            existing = {
                (item["type"], item["line"])
                for item in results["vulnerabilities"]
            }
            for finding in SlitherDetector.analyze(filename):
                key = (finding["type"], finding["line"])
                if key not in existing:
                    results["vulnerabilities"].append(finding)
                    existing.add(key)

        results["vulnerabilities"].sort(
            key=lambda item: (item.get("line", 0), item.get("type", ""))
        )
        results["risk_level"] = self._calculate_risk(results["vulnerabilities"])
        results["vulnerability_count"] = len(results["vulnerabilities"])
        return results

    @staticmethod
    def _calculate_risk(vulnerabilities: List[Dict]) -> str:
        if not vulnerabilities:
            return "LOW"
        severities = [item.get("severity", "").upper() for item in vulnerabilities]
        if "CRITICAL" in severities:
            return "CRITICAL"
        if "HIGH" in severities:
            return "HIGH"
        if "MEDIUM" in severities:
            return "MEDIUM"
        return "LOW"


# ============================================================
# COMMAND LINE
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description="Smart Contract Vulnerability Detector"
    )
    parser.add_argument("file", help="Solidity file to analyze")
    parser.add_argument("--json", help="Save results as JSON")
    parser.add_argument("--report", help="Generate text report")
    parser.add_argument(
        "--no-slither", action="store_true", help="Disable Slither"
    )
    args = parser.parse_args()

    if not Path(args.file).exists():
        print(f"File not found: {args.file}")
        sys.exit(1)

    detector = SmartContractDetector(use_slither=not args.no_slither)
    result = detector.analyze_file(args.file)
    if result is None:
        sys.exit(1)

    print(json.dumps(result, indent=2, ensure_ascii=False))

    if args.json:
        with open(args.json, "w", encoding="utf-8") as file:
            json.dump(result, file, indent=2, ensure_ascii=False)
    if args.report:
        with open(args.report, "w", encoding="utf-8") as file:
            file.write(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
