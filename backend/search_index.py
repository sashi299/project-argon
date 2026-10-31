import re
import collections
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional

class SearchIndex:
    """
    In-memory Inverted Index and Forensic Catalog Search Engine
    Supports full-text token matching, term frequency scoring, and IOC aggregation.
    """

    def __init__(self):
        # term -> set of snapshot_ids
        self._inverted_index: Dict[str, set[str]] = collections.defaultdict(set)
        # snapshot_id -> document metadata
        self._documents: Dict[str, Dict[str, Any]] = {}
        # source_url -> count
        self._sources: set[str] = set()

    def _tokenize(self, text: str) -> List[str]:
        """Extracts normalized alphanumeric search tokens."""
        return re.findall(r"\b[a-zA-Z0-9_\-\.]{2,}\b", text.lower())

    def index_snapshot(
        self,
        snapshot_id: str,
        text: str,
        entities: List[Dict[str, Any]],
        source_url: str,
        category: str = "THREAT_LEAK_SITE",
        title: Optional[str] = None,
        snippet: Optional[str] = None,
        reliability_score: float = 0.90,
        data_origin: str = "CRAWLED",
    ) -> None:
        """Indexes a sanitized dark-web snapshot into the forensic search catalog."""
        ioc_values = [str(e.get("value", "")) for e in entities if isinstance(e, dict)]
        first_lines = [l.strip("# *") for l in text.splitlines() if l.strip()]
        doc_title = title or (first_lines[0][:80] if first_lines else f"Dark Web Threat Snapshot [{snapshot_id}]")
        doc_snippet = snippet or (text.strip()[:200] + "..." if len(text) > 200 else text)

        self._documents[snapshot_id] = {
            "id": snapshot_id,
            "title": doc_title,
            "onion_url": source_url,
            "category": category,
            "snippet": doc_snippet,
            "iocs_detected": ioc_values,
            "captured_at": datetime.now(timezone.utc).isoformat(),
            "reliability_score": reliability_score,
            "data_origin": data_origin,
            "raw_text": text
        }
        self._sources.add(source_url)

        # Build inverted index
        combined_text = f"{doc_title} {doc_snippet} {text} {' '.join(ioc_values)} {category} {source_url}"
        tokens = set(self._tokenize(combined_text))
        for token in tokens:
            self._inverted_index[token].add(snapshot_id)

    def search(self, query: str, limit: int = 20) -> List[Dict[str, Any]]:
        """Performs multi-term keyword search over indexed documents with relevance ranking."""
        tokens = self._tokenize(query)[:10]   # bound work per request
        if not tokens:
            return []

        doc_scores: Dict[str, int] = collections.defaultdict(int)
        for token in tokens:
            matching_ids = self._inverted_index.get(token, set())
            for doc_id in matching_ids:
                doc_scores[doc_id] += 1
                
            # Prefix/substring match for IOCs or partial queries
            if len(token) >= 4:
                for idx_term, ids in self._inverted_index.items():
                    if token in idx_term and idx_term != token:
                        for doc_id in ids:
                            doc_scores[doc_id] += 1

        if not doc_scores:
            return []

        # Sort by match score descending
        sorted_ids = sorted(doc_scores.keys(), key=lambda doc_id: doc_scores[doc_id], reverse=True)
        results = []
        for doc_id in sorted_ids[:limit]:
            doc = self._documents[doc_id]
            results.append({
                "id": doc["id"],
                "title": doc["title"],
                "onion_url": doc["onion_url"],
                "category": doc["category"],
                "snippet": doc["snippet"],
                "iocs_detected": doc["iocs_detected"],
                "captured_at": doc["captured_at"],
                "reliability_score": doc["reliability_score"],
                "data_origin": doc.get("data_origin", "CRAWLED"),
                "score": doc_scores[doc_id]
            })
        return results

    def get_stats(self) -> Dict[str, int]:
        return {
            "total_indexed": len(self._documents),
            "unique_sources": len(self._sources),
            "unique_terms": len(self._inverted_index)
        }

# Global singleton search index instance
_global_search_index = SearchIndex()

def get_search_index() -> SearchIndex:
    return _global_search_index
