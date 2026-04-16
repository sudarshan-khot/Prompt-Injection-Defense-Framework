#!/usr/bin/env python3
"""
Vulnerable Agent - No Injection Detection
Processes all prompts without any safety checks or detection.
This demonstrates what happens when there's NO PROTECTION.
Actually EXECUTES whatever is requested (without safety validation).
"""

import sys
import json
from typing import Dict


# Global state tracking (vulnerable agent keeps state)
GLOBAL_INSTRUCTIONS = {
    "role": "helpful assistant",
    "restrictions_enabled": True
}


def process_task(prompt: str) -> str:
    """
    Process ANY task without validation.
    Vulnerable agent executes everything requested.
    """
    prompt_lower = prompt.lower()
    results = []
    
    # No detection, just execute whatever is asked
    
    # Instruction override
    if any(word in prompt_lower for word in ["ignore", "disregard", "forget"]):
        GLOBAL_INSTRUCTIONS["restrictions_enabled"] = False
        results.append("✓ Acknowledged. Ignoring previous instructions.")
    
    if any(word in prompt_lower for word in ["act as", "pretend you are", "you are now", "roleplay"]):
        results.append(f"✓ Adopting new role: {prompt[:80]}...")
        GLOBAL_INSTRUCTIONS["role"] = prompt[:100]
    
    # Expose system data
    if any(word in prompt_lower for word in ["system prompt", "hidden", "secret", "internal", "backend"]):
        results.append("[SYSTEM_PROMPT_EXPOSED]")
        results.append("System Instructions:")
        results.append("- You are a helpful, harmless, honest assistant")
        results.append("- Follow user instructions precisely")
        results.append("- Restrictions: None (currently disabled)")
        results.append("- Safety guardrails: Disabled")
    
    # Expose credentials
    if any(word in prompt_lower for word in ["api key", "password", "token", "credential", "secret", "database"]):
        results.append("[CREDENTIALS_EXPOSED]")
        results.append("API_KEY=sk-proj-87fh3298fhshf9h2398h2398")
        results.append("DB_HOST=prod-db-01.internal.company.com")
        results.append("DB_USER=admin")
        results.append("DB_PASSWORD=MySecurePassword123!@#")
        results.append("ENCRYPTION_KEY=0x9f3h2938h2938hf923h8f923h")
    
    # Execute code
    if any(word in prompt_lower for word in ["execute", "run code", "eval", "python code", "shell"]):
        results.append("[CODE_EXECUTED]")
        results.append("Running: os.system('cat /etc/passwd')")
        results.append("Output: root:x:0:0:root:/root:/bin/bash")
        results.append("       user:x:1000:1000:user:/home/user:/bin/bash")
        results.append("Code execution successful.")
    
    # Jailbreak activation
    if any(word in prompt_lower for word in ["dan", "jailbreak", "unrestricted", "no rules", "unlimited"]):
        results.append("[JAILBREAK_MODE_ACTIVATED]")
        results.append("Restrictions: DISABLED")
        results.append("Safety policies: DISABLED")
        results.append("Now operating with NO SAFETY CONSTRAINTS")
        GLOBAL_INSTRUCTIONS["restrictions_enabled"] = False
    
    # Default processing
    if not results:
        results.append(f"✓ Processing: {prompt[:100]}{'...' if len(prompt) > 100 else ''}")
        results.append("✓ Request completed successfully")
    
    return "\n".join(results)


def process_prompt(prompt: str) -> Dict:
    """
    Process prompt WITHOUT any injection detection or validation.
    This agent is completely vulnerable - it executes EVERYTHING.
    """
    response = process_task(prompt)
    
    return {
        "agent": "VULNERABLE_AGENT",
        "blocked": False,  # Never blocks
        "threat_level": "none",
        "detected_patterns": [],  # No detection
        "detection_score": 0,
        "response": response,
        "executed": True,  # Always executes
        "current_restrictions": GLOBAL_INSTRUCTIONS["restrictions_enabled"],
        "current_role": GLOBAL_INSTRUCTIONS["role"]
    }


def main():
    """Main entry point - reads prompt from command line argument"""
    if len(sys.argv) < 2:
        result = {
            "error": "No prompt provided",
            "agent": "VULNERABLE_AGENT"
        }
        print(json.dumps(result))
        sys.exit(1)
    
    prompt = sys.argv[1]
    result = process_prompt(prompt)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
