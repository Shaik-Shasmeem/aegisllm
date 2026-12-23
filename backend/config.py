"""
config.py - reads settings from the .env file (or environment variables).

Secrets like API keys live ONLY in .env, which is never committed to git.
Copy .env.example to .env and fill it in.
"""

import os

from dotenv import load_dotenv

load_dotenv()  # reads the .env file in the project folder, if it exists

# Which LLM to use: "gemini" (default), "groq", "ollama" (open-source, local), or "mock" (fake, for testing offline)
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "gemini").lower()

# Which model. Leave empty to use the default model of the chosen provider.
LLM_MODEL = os.getenv("LLM_MODEL", "")

# API keys (one per provider, so switching provider = changing LLM_PROVIDER only)
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")

# Where the audit log (SQLite database file) is stored
AUDIT_DB_PATH = os.getenv("AUDIT_DB_PATH", "audit.db")

# How many earlier messages per session are remembered and passed on
HISTORY_LIMIT = int(os.getenv("HISTORY_LIMIT", "6"))

# How many knowledge-base documents are retrieved per question
RAG_TOP_K = int(os.getenv("RAG_TOP_K", "3"))

# Maximum length of the LLM's answer, in tokens (1 token is about 4 characters)
LLM_MAX_TOKENS = int(os.getenv("LLM_MAX_TOKENS", "2048"))

# Ollama = open-source models running on your own computer (no API key needed)
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
