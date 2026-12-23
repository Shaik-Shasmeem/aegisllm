"""
rag.py - a tiny "knowledge base" search (RAG = Retrieval-Augmented Generation).

Idea: before asking the LLM, we look up company documents related to the
question and give them to the LLM as extra context.

The documents are plain .md files in backend/knowledge_base/ (all synthetic).
Search is simple keyword matching: the more question words appear in a
document, the higher its score.
"""

import re
from dataclasses import dataclass
from pathlib import Path

KB_DIR = Path(__file__).parent / "knowledge_base"

# Very common words that say nothing about the topic
STOPWORDS = {
    "the", "and", "for", "are", "what", "how", "who", "can", "does", "our", "you", "your",
    "with", "that", "this", "from", "have", "has", "about", "please", "tell", "get", "any",
    "many", "much", "day", "days", "per", "policy", "company",
}


@dataclass
class Document:
    doc_id: str  # the file name without ".md", e.g. "leave-policy"
    title: str
    text: str


def load_documents() -> list[Document]:
    """Read every .md file in the knowledge base folder."""
    docs = []
    for path in sorted(KB_DIR.glob("*.md")):
        lines = path.read_text(encoding="utf-8").splitlines()
        title = lines[0].lstrip("# ").strip()  # first line is "# Title"
        docs.append(Document(doc_id=path.stem, title=title, text="\n".join(lines[1:]).strip()))
    return docs


def _keywords(text: str) -> set[str]:
    """Lowercase words, no stopwords, trailing 's' removed so 'refunds' matches 'refund'."""
    words = re.findall(r"[a-z]+", text.lower())
    return {w.rstrip("s") for w in words if len(w) > 2 and w not in STOPWORDS}


def search(query: str, top_k: int = 3) -> list[Document]:
    """Return up to top_k documents that share the most keywords with the query."""
    query_words = _keywords(query)
    scored = []
    for doc in load_documents():
        score = len(query_words & _keywords(doc.title + " " + doc.text))
        if score > 0:
            scored.append((score, doc))
    scored.sort(key=lambda pair: pair[0], reverse=True)
    return [doc for _, doc in scored[:top_k]]
