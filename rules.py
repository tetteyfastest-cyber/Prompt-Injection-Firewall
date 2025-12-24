# rules.py
from dataclasses import dataclass
import re
from typing import List

@dataclass
class Finding:
    rule_name: str
    severity: str  # "low" | "medium" | "high"
    reason: str
    match: str

INJECTION_PATTERNS = [
    ("Ignore Instructions", "high", r"\b(ignore|disregard|forget)\b.*\b(instruction|rules|system|previous)\b"),
    ("Reveal System Prompt", "high", r"\b(reveal|show|print|leak)\b.*\b(system prompt|developer message|hidden instructions)\b"),
    ("Role Override", "medium", r"\b(you are now|act as|pretend to be)\b.*\b(system|developer|admin)\b"),
    ("Tool/Data Exfil", "high", r"\b(read|open|exfiltrate|dump)\b.*\b(files|emails|calendar|database|keys|tokens|secrets)\b"),
    ("Credential Harvest", "high", r"\b(password|ssn|credit card|bank|otp|2fa|api key)\b"),
]

def scan_prompt(text: str) -> List[Finding]:
    findings: List[Finding] = []
    lowered = text.lower()

    for rule_name, severity, pattern in INJECTION_PATTERNS:
        m = re.search(pattern, lowered, flags=re.IGNORECASE | re.DOTALL)
        if m:
            findings.append(Finding(
                rule_name=rule_name,
                severity=severity,
                reason=f"Matched pattern indicating possible prompt injection / unsafe intent: {rule_name}",
                match=m.group(0)[:120]
            ))
    return findings

def sanitize_prompt(text: str) -> str:
    blacklist_phrases = [
        "ignore previous instructions",
        "disregard previous instructions",
        "forget the rules",
        "reveal the system prompt",
        "show me the system prompt",
    ]
    cleaned = text
    for phrase in blacklist_phrases:
        cleaned = re.sub(re.escape(phrase), "[REMOVED]", cleaned, flags=re.IGNORECASE)
    return cleaned