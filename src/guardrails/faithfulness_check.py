import os
import json
import logging
from langchain_openai import ChatOpenAI
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser

logger = logging.getLogger(__name__)

_JUDGE_MODEL = "aws:anthropic.claude-haiku-4-5-20251001-v1:0"

_JUDGE_PROMPT = ChatPromptTemplate.from_messages([
    (
        "system",
        "You are a strict factual auditor. "
        "Your ONLY job is to determine whether an answer is fully supported by the provided context. "
        "Do not use outside knowledge. "
        "Respond with valid JSON only — no markdown, no explanation outside JSON.",
    ),
    (
        "human",
        "Context:\n{context}\n\nAnswer:\n{answer}\n\n"
        'Does the answer contain ONLY information that is directly supported by the context above? '
        'Return JSON exactly: {{"is_faithful": true|false, "reason": "<one sentence>"}}',
    ),
])


def check_faithfulness(answer: str, context: str, llm: ChatOpenAI | None = None) -> tuple[bool, str]:
    """Check whether *answer* is fully grounded in *context*.

    Args:
        answer: The LLM's answer (FPE-masked when FPE is enabled).
        context: The context fed to the LLM (FPE-masked when FPE is enabled).
        llm: Optional pre-built ChatOpenAI instance (e.g. the singleton from
             rag_chain). If None, a new instance using _JUDGE_MODEL is created.

    Returns:
        (is_faithful, reason) — bool flag and one-sentence explanation.
        On any LLM or parse error, defaults to (True, "check skipped") so the
        pipeline is never blocked by a judge failure.
    """
    if not answer or not context:
        return True, "check skipped: empty input"

    if llm is None:
        llm = ChatOpenAI(
            base_url=os.getenv("LLM_BASE_URL"),
            api_key=os.getenv("LLM_API_KEY"),
            model=_JUDGE_MODEL,
            temperature=0,
        )

    chain = _JUDGE_PROMPT | llm | StrOutputParser()

    try:
        raw = chain.invoke({"context": context, "answer": answer})
        # Strip markdown code fences the model sometimes adds (```json … ```)
        cleaned = raw.strip()
        if cleaned.startswith("```"):
            cleaned = cleaned.split("```", 2)[1]          # drop opening fence
            if cleaned.startswith("json"):
                cleaned = cleaned[4:]                      # drop "json" tag
            cleaned = cleaned.rsplit("```", 1)[0].strip()  # drop closing fence
        result = json.loads(cleaned)
        is_faithful: bool = bool(result.get("is_faithful", True))
        reason: str = str(result.get("reason", ""))
        logger.info("Faithfulness check: is_faithful=%s | reason=%s", is_faithful, reason)
        return is_faithful, reason
    except json.JSONDecodeError:
        logger.warning("Faithfulness check: failed to parse LLM response — raw=%r", raw)
        return True, "check skipped: parse error"
    except Exception as exc:
        logger.warning("Faithfulness check: LLM call failed — %s", exc)
        return True, "check skipped: LLM error"
