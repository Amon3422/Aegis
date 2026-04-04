import os
import logging
import requests

logger = logging.getLogger(__name__)

_JINA_RERANK_URL = "https://api.jina.ai/v1/rerank"
_JINA_RERANK_MODEL = "jina-reranker-v3"


def rerank(query: str, documents: list[str], top_n: int = 3) -> list[str]:
    """Rerank documents by relevance to query using Jina Reranker API.

    Both *query* and *documents* MUST be FPE-masked before calling so that
    PII never reaches the external Jina endpoint in plaintext.

    FPE determinism ensures the same entity maps to the same ciphertext in
    both query and document tokens, preserving relevance signals for the
    reranker (e.g. "Sul7 Sx8" in query will overlap with "Sul7 Sx8" in the
    employee directory chunk).

    Returns the top_n documents in reranked order. On any API error,
    falls back to the original order (first top_n docs) so the pipeline is
    never blocked by a reranker failure.
    """
    api_key = os.getenv("JINA_API_KEY")
    if not api_key:
        logger.warning("Reranker: JINA_API_KEY not set — skipping, using original order")
        return documents[:top_n]

    if not documents:
        return []

    try:
        response = requests.post(
            _JINA_RERANK_URL,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": _JINA_RERANK_MODEL,
                "query": query,
                "documents": documents,
                "top_n": top_n,
                "return_documents": True,
            },
            timeout=15,
        )
        response.raise_for_status()
        results = response.json()["results"]
        ranked = [r["document"]["text"] for r in results]
        logger.info(
            "Reranker: selected top %d/%d chunks (model=%s)",
            top_n, len(documents), _JINA_RERANK_MODEL,
        )
        return ranked
    except requests.exceptions.Timeout:
        logger.warning("Reranker: request timed out — falling back to original order")
        return documents[:top_n]
    except Exception as exc:
        logger.warning("Reranker: API call failed — %s — falling back to original order", exc)
        return documents[:top_n]
