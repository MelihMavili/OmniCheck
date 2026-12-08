"""
Result Formatter Utilities Module.
Converts raw T-SQL query result sets and PowerShell outputs into clean, concise executive DBA sentences for Word report 'Tespitler' section.
"""

from typing import List, Dict, Any, Optional

def clean_finding_text(
    results: List[Dict[str, Any]], 
    summary_fn: Optional[Any] = None,
    no_issue_text: str = "Bu kontrol için sahada özel bir olumsuz bulguya rastlanmamıştır."
) -> str:
    """
    Converts raw query results into concise human-readable Turkish DBA sentences.
    """
    if not results:
        return no_issue_text

    if summary_fn:
        return summary_fn(results)

    # General clean list formatting (maximum 5 key highlights)
    items = []
    for r in results[:5]:
        parts = [f"{v}" for k, v in r.items() if v is not None and str(v).strip() != ""]
        if parts:
            items.append(" - ".join(parts[:3]))

    if items:
        count_str = f"Yapılan kontrollerde toplam {len(results)} kayıt/durum tespit edilmiştir:\n• " + "\n• ".join(items)
        if len(results) > 5:
            count_str += f"\n• ... (+{len(results) - 5} diğer kayıt)"
        return count_str

    return no_issue_text
