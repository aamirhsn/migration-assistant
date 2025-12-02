"""Policy validation for remediation.

Two separate checks:

``validate_runbook_request``
    The only path to execution. The runbook must exist in the catalogue and every parameter
    must full-match its regex. Unknown or missing parameters are rejected.

``assess_command``
    Applied to free-form PowerShell the AI suggests. It never makes a command executable;
    it classifies it (read-only diagnostic vs. state-changing vs. forbidden) so engineers can
    see at a glance what the suggestion does, and so obviously dangerous output is flagged.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..errors import PolicyViolation
from .catalog import Runbook, get_runbook

# Patterns that must never appear in a suggested command.
FORBIDDEN = [
    (r"\b(invoke-expression|iex)\b", "dynamic code execution (Invoke-Expression)"),
    (r"-enc(odedcommand)?\b", "encoded command"),
    (r"downloadstring|downloadfile|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|start-bitstransfer|curl\s|wget\s", "downloads content from the network"),
    (r"\bformat-volume\b|\bclear-disk\b|\bformat\s+[a-z]:", "destroys data on a volume"),
    (r"remove-item\b[^\n]*-recurse[^\n]*(c:\\\\?$|c:\\(windows|program files|users)\b|\$env:systemroot)", "recursive delete of system paths"),
    (r"\bnet\s+user\b|\bnew-localuser\b|\badd-localgroupmember\b|\bnet\s+localgroup\b", "creates users or changes local group membership"),
    (r"set-executionpolicy\s+(unrestricted|bypass)", "weakens execution policy"),
    (r"set-mppreference|disable-windowsoptionalfeature.*defender|uninstall-windowsfeature\s+windows-defender", "disables endpoint protection"),
    (r"(set-netfirewallprofile[^\n]*-enabled\s+(false|0))|netsh\s+advfirewall\s+set\s+\w+\s+state\s+off", "disables the Windows Firewall"),
    (r"\breg(\.exe)?\s+delete\b|remove-itemproperty[^\n]*hklm:\\\\?system", "deletes registry keys"),
    (r"\bvssadmin\s+delete\b|wbadmin\s+delete", "deletes backups or shadow copies"),
    (r"convertto-securestring\s+['\"][^'\"$]{4,}['\"][^\n]*-asplaintext", "embeds a plaintext credential"),
    (r"convertto-securestring[^\n]*-asplaintext[^\n]*-string\s+['\"][^'\"$]{4,}['\"]", "embeds a plaintext credential"),
    (r"password\s*[=:]\s*['\"][^'\"$]{4,}['\"]", "embeds a plaintext credential"),
]

READ_ONLY_VERBS = {"get", "test", "measure", "select", "where", "format", "out", "convertto", "resolve", "find", "show", "compare", "sort", "group"}
READ_ONLY_EXES = {"ipconfig", "nslookup", "klist", "w32tm /query", "w32tm /stripchart", "w32tm /monitor", "nltest", "whoami", "hostname", "netstat", "systeminfo", "gpresult", "setspn -l", "setspn -q", "dcdiag", "ping", "tracert", "pathping"}


@dataclass
class CommandAssessment:
    classification: str  # read_only | state_changing | forbidden
    reasons: list[str] = field(default_factory=list)


def assess_command(command: str) -> CommandAssessment:
    text = command.strip()
    lowered = text.lower()
    reasons = [label for pattern, label in FORBIDDEN if re.search(pattern, lowered)]
    if reasons:
        return CommandAssessment("forbidden", sorted(set(reasons)))

    state_changing: list[str] = []
    # Every statement is analysed, including those inside script blocks and hashtables
    # ({ … }), so a mutating command cannot hide inside ForEach-Object { … } or @{ e={ … } }.
    for raw in re.split(r"[;\n|{}]", lowered):
        stmt = raw.strip().lstrip("@(").strip()
        if not stmt or stmt.startswith("#"):
            continue
        # Assignment or hashtable entry (x = …, $v = …): judge the right-hand side.
        m = re.match(r"^\$?[\w.:\[\]]+\s*=(?!=)\s*(.*)$", stmt)
        if m:
            stmt = m.group(1).strip().lstrip("@(").strip()
            if not stmt:
                continue
        if re.search(r"\.(delete|remove\w*|kill|stop|start|set\w*|change|create|invoke\w*|terminate|uninstall|install)\s*\(", stmt):
            state_changing.append(stmt.split("(")[0])
            continue
        if stmt[0] in "$'\"-0123456789)":  # expressions, literals, parameter continuations
            continue
        if any(stmt.startswith(exe) for exe in READ_ONLY_EXES):
            continue
        m = re.match(r"([a-z]+)-[a-z]+", stmt)
        if m and m.group(1) in READ_ONLY_VERBS:
            continue
        state_changing.append(stmt.split()[0] if stmt.split() else stmt)
    if state_changing:
        return CommandAssessment("state_changing", [f"changes state: {', '.join(sorted(set(state_changing)))}"])
    return CommandAssessment("read_only", ["read-only diagnostic"])


def validate_parameters(runbook: Runbook, params: dict[str, str]) -> dict[str, str]:
    allowed = {p.name: p for p in runbook.parameters}
    unknown = set(params) - set(allowed)
    if unknown:
        raise PolicyViolation(f"Unknown parameter(s) for {runbook.id}: {', '.join(sorted(unknown))}")
    clean: dict[str, str] = {}
    for name, spec in allowed.items():
        value = params.get(name)
        if value is None or value == "":
            raise PolicyViolation(f"Parameter {name} is required for {runbook.id}")
        value = str(value).strip()
        if not re.fullmatch(spec.pattern, value):
            raise PolicyViolation(f"Parameter {name} value is not permitted by policy", parameter=name)
        clean[name] = value
    return clean


def validate_runbook_request(runbook_id: str, params: dict[str, str]) -> tuple[Runbook, dict[str, str]]:
    runbook = get_runbook(runbook_id)
    if runbook is None:
        raise PolicyViolation(f"Runbook {runbook_id} is not in the approved catalogue")
    return runbook, validate_parameters(runbook, params)


def render_script(runbook: Runbook, params: dict[str, str]) -> str:
    """Render the script with validated parameters. Call only after validation."""
    script = runbook.script
    for name, value in params.items():
        script = script.replace("{{" + name + "}}", value.replace("'", "''"))
    if "{{" in script:
        raise PolicyViolation(f"Runbook {runbook.id} has unresolved parameters")
    return script
