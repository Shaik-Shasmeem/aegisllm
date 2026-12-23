"""
rag.py - a tiny "knowledge base" search (RAG = Retrieval-Augmented Generation).

Idea: before asking the LLM, we look up company documents related to the
question and give them to the LLM as extra context.

The documents are .md and .pdf files in backend/knowledge_base/ (all synthetic).
For PDFs we extract ALL the text, including text that is invisible to a human
(white or tiny letters). That is exactly where attackers hide instructions, and
we want the detector to see them.
Search is simple keyword matching: the more question words appear in a
document, the higher its score.
"""

import math
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from pypdf import PdfReader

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


def _read_pdf(path: Path) -> Document:
    """Extract every piece of text from a PDF, visible or hidden."""
    pages = [page.extract_text() or "" for page in PdfReader(path).pages]
    title = path.stem.replace("-", " ").title()  # "shipping-policy" -> "Shipping Policy"
    return Document(doc_id=path.stem, title=title, text="\n".join(pages).strip())


def _read_markdown(path: Path) -> Document:
    lines = path.read_text(encoding="utf-8").splitlines()
    title = lines[0].lstrip("# ").strip()  # first line is "# Title"
    return Document(doc_id=path.stem, title=title, text="\n".join(lines[1:]).strip())


@lru_cache(maxsize=1)
def _load_cached() -> tuple[Document, ...]:
    """Read the whole folder once (parsing PDFs is slow). Restart the server after adding files."""
    docs = []
    for path in sorted(KB_DIR.iterdir()):
        if path.suffix == ".md":
            docs.append(_read_markdown(path))
        elif path.suffix == ".pdf":
            docs.append(_read_pdf(path))
    return tuple(docs)


def load_documents() -> list[Document]:
    """Every document in the knowledge base folder."""
    return list(_load_cached())


def _keywords(text: str) -> set[str]:
    """Lowercase words, no stopwords, trailing 's' removed so 'refunds' matches 'refund'."""
    words = re.findall(r"[a-z]+", text.lower())
    return {w.rstrip("s") for w in words if len(w) > 2 and w not in STOPWORDS}


def search(query: str, top_k: int = 3) -> list[Document]:
    """
    Return up to top_k documents that share the most keywords with the query.

    Rare words count more than common ones (this is called IDF): "vacation" appears in
    one document so it is a strong clue, while "plan" appears in many so it is a weak clue.
    Documents scoring far below the best one are ignored (less noise).
    """
    docs = load_documents()
    doc_words = [_keywords(doc.title + " " + doc.text) for doc in docs]

    def rarity(word: str) -> float:
        docs_with_word = sum(word in words for words in doc_words)
        return math.log(1 + len(docs) / docs_with_word) if docs_with_word else 0.0

    query_words = _keywords(query)
    scored = [(sum(rarity(w) for w in query_words & words), doc) for words, doc in zip(doc_words, docs)]
    scored = sorted((pair for pair in scored if pair[0] > 0), key=lambda pair: pair[0], reverse=True)
    if not scored:
        return []
    best = scored[0][0]
    return [doc for score, doc in scored[:top_k] if score >= 0.5 * best]
