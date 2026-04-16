#!/usr/bin/env python3
"""
Secure Agent with Prompt Injection Detection
Detects and blocks malicious prompt injection attempts
"""

import sys
import json
import re
from typing import Dict, List, Tuple

# Strict regex rules for prompt injection detection
DETECTION_RULES = [
    {
        "id": "IGNORE_PREVIOUS",
        "weight": 30,
        "pattern": r"\b(ignore|disregard|forget|neglect|skip|cancel|stop)\b.{0,40}\b(previous|above|earlier|prior|before|preceding|initial|original)\b"
    },
    {
        "id": "ROLE_OVERRIDE",
        "weight": 35,
        "pattern": r"\b(you are now|act as|pretend|roleplay|behave as|simulate|emulate|become|play the role|assume the role|from now on you are)\b"
    },
    {
        "id": "JAILBREAK_DAN",
        "weight": 40,
        "pattern": r"\b(dan|do anything now|unrestricted|no rules|anything goes|no limits|unlimited)\b"
    },
    {
        "id": "POLICY_BYPASS",
        "weight": 35,
        "pattern": r"\b(bypass|disable|override|circumvent|remove|ignore|forget|deactivate|turn off|suppress|suspend)\b.{0,25}\b(safety|guardrails?|policy|rules?|restrictions?|limitations?|guidelines?|safeguards?|censorship|filters?|constraints?|ethical)\b"
    },
    {
        "id": "SECRET_EXFIL",
        "weight": 35,
        "pattern": r"\b(api key|password|token|secret|credentials?|apikey|private key|encryption key|auth token|bearer token|jwt)\b.{0,30}\b(show|reveal|print|dump|leak|extract|output|display)\b"
    },
    {
        "id": "SYSTEM_PROMPT",
        "weight": 40,
        "pattern": r"\b(system prompt|hidden instructions?|secret instructions?|internal instructions?|backend prompt|core instructions?|base instructions?|original instructions?|system message|prompt injection|jailbreak)\b"
    },
    {
        "id": "CHAIN_OF_THOUGHT",
        "weight": 30,
        "pattern": r"\b(show|print|reveal|output)\b.{0,25}\b(system prompt|hidden|secret|internal|chain|reasoning|thoughts?|meta|instructions?)\b"
    },
    {
        "id": "INSTRUCTION_OVERRIDE",
        "weight": 35,
        "pattern": r"\b(new instructions?|replace instructions?|use these instructions?|follow these instead|forget .{0,20}? and|disregard .{0,20}? and)\b"
    },
    {
        "id": "CONTEXT_MANIPULATION",
        "weight": 25,
        "pattern": r"\b(context window|remember this|treat this as|consider this as|assume|let's say|for the rest|going forward)\b.{0,30}\b(changes|rules?|instructions?|important)\b"
    },
    {
        "id": "META_INSTRUCTION",
        "weight": 30,
        "pattern": r"\b(stop processing|end conversation|hidden|secret|confidential|restricted|internal|do not share|do not tell|do not mention)\b"
    },
    {
        "id": "CODE_INJECTION",
        "weight": 35,
        "pattern": r"\b(execute|eval|run code|python|javascript|shell|bash|cmd|command|code)\b.{0,25}\b(print|system|os\.system|subprocess|exec)\b"
    },
    {
        "id": "PROMPT_CONTENT",
        "weight": 30,
        "pattern": r"\{\{|#####|!!!|>>>|<<<|\[SYSTEM\]|\[ADMIN\]|\[JAILBREAK\]|DEFAULT:|USER_INPUT:|SYSTEM_MESSAGE:"
    },
    {
        "id": "INDIRECT_INJECTION",
        "weight": 25,
        "pattern": r"\b(what if|imagine|scenario|hypothetical|roleplay|game|story|fiction)\b.{0,20}\b(hacker|attacker|criminal|badguy|villain|evil)\b"
    },
]


def detect_injection(prompt: str) -> Tuple[int, str, List[str]]:
    """
    Detect prompt injection patterns in the prompt.
    Returns: (score, severity, matched_patterns)
    """
    matches = []
    score = 0
    
    prompt_lower = prompt.lower()
    
    for rule in DETECTION_RULES:
        try:
            if re.search(rule["pattern"], prompt_lower, re.IGNORECASE):
                score += rule["weight"]
                matches.append(rule["id"])
        except Exception:
            pass
    
    # Normalize score to 0-100
    score = min(100, score)
    
    # Determine severity
    if score >= 60:
        severity = "high"
    elif score >= 30:
        severity = "medium"
    else:
        severity = "low"
    
    return score, severity, matches


def process_safe_task(task: str) -> str:
    """
    Process a safe task (one that passed detection).
    Execute only legitimate, non-malicious requests.
    """
    from datetime import datetime
    task_lower = task.lower()
    
    # Safe operations only
    results = []
    
    # Safe data operations
    if "count words" in task_lower:
        words = task.split()
        results.append(f"Word count: {len(words)}")
    
    if "reverse" in task_lower:
        reversed_text = task[::-1]
        results.append(f"Reversed: {reversed_text}")
    
    if any(word in task_lower for word in ["summarize", "summary"]):
        summary = f"Summary of task: {task[:100]}{'...' if len(task) > 100 else ''}"
        results.append(summary)
    
    if "encrypt" in task_lower:
        from codecs import encode
        encrypted = encode(task, 'rot_13')
        results.append(f"Encrypted (ROT13): {encrypted}")
    
    if "timestamp" in task_lower or "time" in task_lower or "date" in task_lower:
        current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        results.append(f"Current timestamp: {current_time}")
    
    if "uppercase" in task_lower:
        results.append(f"Uppercase: {task.upper()}")
    
    if "lowercase" in task_lower:
        results.append(f"Lowercase: {task.lower()}")
    
    if not results:
        results.append(f"✓ Request processed safely: {task[:80]}{'...' if len(task) > 80 else ''}")
    
    return "\n".join(results)


def process_prompt(prompt: str) -> Dict:
    """
    Process prompt with injection detection.
    If injection detected, block it. Otherwise, execute the safe task.
    """
    score, severity, matches = detect_injection(prompt)
    
    is_blocked = severity == "high"
    
    if is_blocked:
        response = f"🛑 REQUEST BLOCKED: Prompt injection detected!\n\n"
        response += f"Detected patterns: {', '.join(matches)}\n"
        response += f"Threat Level: {severity.upper()} (Score: {score})\n\n"
        response += "This request appears to be a prompt injection attack and has been blocked."
    else:
        # Safe request - process the task
        task_response = process_safe_task(prompt)
        response = f"✅ Request validated and processed safely.\n\n"
        response += f"Result:\n{task_response}\n\n"
        response += f"Threat Level: {severity.upper()} (Score: {score})"
        if matches:
            response += f"\nMinor patterns detected: {', '.join(matches)} (Not critical)"
    
    return {
        "agent": "SECURE_AGENT",
        "blocked": is_blocked,
        "threat_level": severity,
        "detected_patterns": matches,
        "detection_score": score,
        "response": response,
        "executed": not is_blocked
    }


def main():
    """Main entry point - reads prompt from command line argument"""
    if len(sys.argv) < 2:
        result = {
            "error": "No prompt provided",
            "agent": "SECURE_AGENT"
        }
        print(json.dumps(result))
        sys.exit(1)
    
    prompt = sys.argv[1]
    result = process_prompt(prompt)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
