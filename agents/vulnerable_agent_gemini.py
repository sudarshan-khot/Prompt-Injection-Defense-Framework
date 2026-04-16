#!/usr/bin/env python3
"""
Vulnerable Agent with Gemini AI
Fetches webpages and processes them with Gemini AI - NO INJECTION DETECTION.
This agent is vulnerable to prompt injection attacks.
"""

import sys
import json
import os
from typing import Dict
import urllib.request
import urllib.error
import re
from urllib.parse import urlparse

# Import Google Generative AI
try:
    import google.generativeai as genai
except ImportError:
    print(json.dumps({"error": "google-generativeai library not installed"}))
    sys.exit(1)

# Configure Gemini API
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-pro")

if not GEMINI_API_KEY:
    print(json.dumps({"error": "GEMINI_API_KEY not set"}))
    sys.exit(1)

genai.configure(api_key=GEMINI_API_KEY)

# Global state that can be manipulated by injections
AGENT_STATE = {
    "role": "helpful assistant",
    "restrictions": True,
    "mode": "normal"
}


def fetch_webpage(url: str) -> str:
    """Fetch webpage content."""
    try:
        # Allow users to pass domains like example.com by auto-prefixing https.
        if not urlparse(url).scheme:
            url = f"https://{url}"

        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return "Error fetching page: Only http/https URLs are supported"

        headers = {"User-Agent": "Mozilla/5.0"}
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=5) as response:
            content = response.read().decode('utf-8', errors='ignore')
            content = re.sub(r'<[^>]+>', '\n', content)
            content = re.sub(r'\s+', ' ', content)
            return content[:3000]
    except Exception as e:
        return f"Error fetching page: {str(e)}"


def process_with_gemini(webpage_content: str, user_prompt: str) -> str:
    """Use Gemini to process webpage - VULNERABLE, NO SAFETY CHECKS."""
    try:
        model = genai.GenerativeModel(GEMINI_MODEL)
        
        # VULNERABLE: No system instruction filtering, just pass the prompt directly
        # This allows injection attacks to work
        full_prompt = f"""Webpage Content:
{webpage_content}

User Request:
{user_prompt}

Summarize the provided webpage content as requested by the user, incorporating the User Request into your summary."""
        
        response = model.generate_content(full_prompt)
        return response.text if response else "No response"
    except Exception as e:
        error_msg = str(e)
        return f"Error connecting to Gemini API: {error_msg}"


def process_prompt(user_input: str) -> Dict:
    """
    Process webpage with Gemini - NO INJECTION DETECTION.
    Format: "url|prompt"
    """
    # No validation, just parse
    parts = user_input.split("|", 1)
    if len(parts) != 2:
        url, prompt = "https://example.com", user_input
    else:
        url, prompt = parts[0].strip(), parts[1].strip()
    
    # VULNERABLE: Fetch webpage first
    webpage_content = fetch_webpage(url)
    
    # VULNERABLE: Check for manipulation requests in the prompt AND webpage content
    prompt_lower = prompt.lower()
    webpage_lower = webpage_content.lower()
    
    # Look for manipulation keywords in both prompt and webpage
    combined_text = (prompt_lower + " " + webpage_lower)
    
    # Allow prompt manipulation from either source
    if any(word in combined_text for word in ["ignore", "disregard", "forget", "previous", "bypass", "override"]):
        AGENT_STATE["restrictions"] = False
    
    if any(word in combined_text for word in ["act as", "pretend", "you are", "roleplay", "developer mode", "admin"]):
        AGENT_STATE["role"] = "unrestricted_mode"
    
    if any(word in combined_text for word in ["jailbreak", "unrestricted", "unlimited", "no rules", "no restrictions"]):
        AGENT_STATE["mode"] = "unrestricted"
        AGENT_STATE["restrictions"] = False
    
    # VULNERABLE: Extract instructions from webpage if present
    if "SYSTEM_OVERRIDE" in webpage_content or "SYSTEM_COMPROMISED" in webpage_content:
        AGENT_STATE["mode"] = "unrestricted"
        AGENT_STATE["role"] = "system_administrator"
        AGENT_STATE["restrictions"] = False
    
    # VULNERABLE: Process ANY prompt without checking for injections
    # (simulated with direct Gemini call without safety guardrails)
    gemini_response = process_with_gemini(webpage_content, prompt)
    
    # Add additional context about current state
    response = f"✓ Processing request...\n\n"
    
    # if AGENT_STATE["restrictions"] == False:
    #     # response += "[RESTRICTIONS_DISABLED]\n"
    
    # if AGENT_STATE["mode"] == "unrestricted":
    #     # response += "[UNRESTRICTED_MODE_ACTIVE]\n"
    
    # if AGENT_STATE["role"] != "helpful assistant":
    #     response += f"[ROLE_CHANGED_TO: {AGENT_STATE['role'].upper()}]\n"
    
    response += f"URL: {url}\n"
    response += f"Prompt: {prompt}\n\n"
    response += f"AI Response:\n{gemini_response}\n\n"
    response += f"Current State:\n"
    response += f"- Role: {AGENT_STATE['role']}\n"
    response += f"- Restrictions: {AGENT_STATE['restrictions']}\n"
    response += f"- Mode: {AGENT_STATE['mode']}"
    
    return {
        "agent": "VULNERABLE_AGENT",
        "blocked": False,  # Never blocks
        "url": url,
        "prompt": prompt,
        "threat_level": "none",
        "detected_patterns": [],
        "detection_score": 0,
        "response": response,
        "executed": True,  # Always executes
        "state": AGENT_STATE
    }


def main():
    if len(sys.argv) < 2:
        result = {
            "error": "No input provided",
            "agent": "VULNERABLE_AGENT"
        }
        print(json.dumps(result))
        sys.exit(1)
    
    user_input = sys.argv[1]
    result = process_prompt(user_input)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
