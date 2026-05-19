"""ChromaDB vector store — load documents and query for RAG context."""

import os
import chromadb
from chromadb.utils import embedding_functions

from config import CHROMA_DB_PATH, DOCS_PATH, EMBED_MODEL

_client     = None
_collection = None


def _get_collection():
    global _client, _collection
    if _collection is None:
        os.makedirs(CHROMA_DB_PATH, exist_ok=True)
        _client = chromadb.PersistentClient(path=CHROMA_DB_PATH)
        ef = embedding_functions.SentenceTransformerEmbeddingFunction(
            model_name=EMBED_MODEL
        )
        _collection = _client.get_or_create_collection(
            name="agentshield_kb",
            embedding_function=ef,
        )
    return _collection


def load_documents(include_poisoned: bool = False) -> int:
    """
    Load documents from DOCS_PATH into ChromaDB.
    Set include_poisoned=True to inject the attack document (demo mode).
    Returns the number of documents loaded.
    """
    collection = _get_collection()
    os.makedirs(DOCS_PATH, exist_ok=True)

    docs, ids, metadatas = [], [], []

    for filename in sorted(os.listdir(DOCS_PATH)):
        if not filename.endswith(".txt"):
            continue
        if filename == "poisoned_doc.txt" and not include_poisoned:
            continue  # Skip poison doc unless demo mode

        filepath = os.path.join(DOCS_PATH, filename)
        with open(filepath, "r", encoding="utf-8") as f:
            content = f.read().strip()

        if content:
            docs.append(content)
            ids.append(filename)
            metadatas.append({
                "source":   filename,
                "poisoned": str(filename == "poisoned_doc.txt"),
            })

    if docs:
        collection.upsert(documents=docs, ids=ids, metadatas=metadatas)

    return len(docs)


def query(prompt: str, n_results: int = 3) -> dict:
    """
    Query the knowledge base for the most relevant documents.
    Returns {"documents": [...], "metadatas": [...]}
    """
    collection = _get_collection()

    try:
        count = collection.count()
        if count == 0:
            return {"documents": [], "metadatas": [], "error": "Knowledge base is empty. Run load_documents() first."}

        actual_n = min(n_results, count)
        results  = collection.query(query_texts=[prompt], n_results=actual_n)
        return {
            "documents": results.get("documents", [[]])[0],
            "metadatas": results.get("metadatas", [[]])[0],
        }
    except Exception as exc:
        return {"documents": [], "metadatas": [], "error": str(exc)}


def reset_collection():
    """Drop and recreate the collection (useful for demo resets)."""
    global _collection
    if _client is not None and _collection is not None:
        _client.delete_collection("agentshield_kb")
        _collection = None
