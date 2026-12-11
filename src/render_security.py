"""Context-specific output encoding for the local Streamlit console.

Do not use these helpers to construct URLs, JavaScript, CSS or HTML attributes.
React text nodes and Streamlit native text/table widgets already treat data as text.
"""
from html import escape


def html_text(value: object) -> str:
    """Encode a value for an HTML text node in a trusted static template."""
    return escape(str(value), quote=True)


def chart_text(value: object) -> object:
    """Encode chart labels and hover text; preserve non-string/missing values.

    Plotly supports a subset of HTML-like markup in labels. Do not feed raw
    telemetry into that markup context. Original database values stay unchanged.
    """
    return html_text(value) if isinstance(value, str) else value
