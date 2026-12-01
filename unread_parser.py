from __future__ import annotations

import html as html_lib
import re
from dataclasses import dataclass
from typing import Iterable


class UnreadParseError(Exception):
    pass


@dataclass(frozen=True)
class ParseResult:
    unread_count: int
    source: str
    confidence: float


@dataclass(frozen=True)
class _Candidate:
    unread_count: int
    source: str
    confidence: float
    priority: int


_STRICT_SELECTOR_ATTRS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("[data-header-notification-count]", ("data-count", "data-unread", "data-messages-count")),
    ("[data-unread-count]", ("data-unread", "data-count")),
    ("[data-messages-count]", ("data-messages-count", "data-count")),
    (".header__button-notification_new", ("data-count", "data-unread", "aria-label", "title")),
    (".messages-new", ("data-count", "data-unread", "aria-label", "title")),
    (".messages-count", ("data-count", "data-unread", "aria-label", "title")),
    (".chat-count", ("data-count", "data-unread", "aria-label", "title")),
)

_NEAR_KEYWORD_PATTERN = re.compile(
    r"(?:unread|message|messages|chat|mail|zi[nņ]a|zi[nņ]as|neizlas[a-z]*)"
    r"[^0-9]{0,30}(\d{1,4})",
    flags=re.IGNORECASE,
)

_JSON_COUNT_PATTERNS = (
    re.compile(r'"unread(?:_count|Count)?":\s*(\d{1,4})'),
    re.compile(r'"newMessagesCount":\s*(\d{1,4})'),
    re.compile(r'"messagesUnread":\s*(\d{1,4})'),
)

_LOGIN_EMAIL_PATTERN = re.compile(r"""name\s*=\s*["']login\[email\]["']""", flags=re.IGNORECASE)
_LOGIN_PASSWORD_PATTERN = re.compile(
    r"""name\s*=\s*["']login\[password\]["']""",
    flags=re.IGNORECASE,
)

_DIGIT_PATTERN = re.compile(r"\d{1,4}")
_SCRIPT_STYLE_TAG_PATTERN = re.compile(
    r"<(?:script|style)\b[^>]*>.*?</(?:script|style)>",
    flags=re.IGNORECASE | re.DOTALL,
)
_HTML_TAG_PATTERN = re.compile(r"<[^>]+>")
_WHITESPACE_PATTERN = re.compile(r"\s+")
_OPENING_TAG_PATTERN = re.compile(
    r"<(?P<tag>[a-zA-Z][a-zA-Z0-9:_-]*)\b(?P<attrs>[^>]*)>",
    flags=re.IGNORECASE,
)
_ATTR_TOKEN_PATTERN = re.compile(
    r"""([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?""",
)
_CHAT_BADGE_CONTAINER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"""<li\b[^>]*class\s*=\s*(?:"[^"]*header__top-left-group-item_chat[^"]*"|'[^']*header__top-left-group-item_chat[^']*')[^>]*>.*?</li>""",
        flags=re.IGNORECASE | re.DOTALL,
    ),
    re.compile(
        r"""<a\b[^>]*class\s*=\s*(?:"[^"]*header__mobile-chat-button[^"]*"|'[^']*header__mobile-chat-button[^']*')[^>]*>.*?</a>""",
        flags=re.IGNORECASE | re.DOTALL,
    ),
)
_CHAT_BADGE_TAG_PATTERN = re.compile(
    r"""<(?P<tag>span|sup)\b(?P<attrs>(?=[^>]*class\s*=\s*(?:"[^"]*online-counter__count[^"]*"|'[^']*online-counter__count[^']*'))[^>]*)>""",
    flags=re.IGNORECASE,
)


def _to_ints(text: str) -> list[int]:
    return [int(match) for match in _DIGIT_PATTERN.findall(text)]


def _first_value(values: Iterable[int]) -> int | None:
    for value in values:
        if 0 <= value <= 9999:
            return value
    return None


def _looks_like_login_form(html: str) -> bool:
    return bool(_LOGIN_EMAIL_PATTERN.search(html) and _LOGIN_PASSWORD_PATTERN.search(html))


def _choose_best(candidates: list[_Candidate]) -> ParseResult | None:
    if not candidates:
        return None
    chosen = max(candidates, key=lambda item: (item.confidence, item.priority))
    return ParseResult(
        unread_count=chosen.unread_count,
        source=chosen.source,
        confidence=chosen.confidence,
    )


def _extract_json_candidate(raw_html: str) -> _Candidate | None:
    for pattern in _JSON_COUNT_PATTERNS:
        match = pattern.search(raw_html)
        if not match:
            continue
        return _Candidate(
            unread_count=int(match.group(1)),
            source=f"json:{pattern.pattern}",
            confidence=0.93,
            priority=95,
        )
    return None


def _parse_attrs(raw_attrs: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for match in _ATTR_TOKEN_PATTERN.finditer(raw_attrs):
        key = (match.group(1) or "").strip().lower()
        if not key:
            continue
        value = match.group(2) or match.group(3) or match.group(4) or ""
        parsed[key] = value
    return parsed


def _selector_matches(selector: str, attrs: dict[str, str]) -> bool:
    if selector.startswith("[") and selector.endswith("]"):
        required_attr = selector[1:-1].strip().lower()
        return required_attr in attrs
    if selector.startswith("."):
        class_name = selector[1:]
        class_tokens = attrs.get("class", "").split()
        return class_name in class_tokens
    return False


def _class_matches(attrs: dict[str, str], class_name: str) -> bool:
    class_tokens = attrs.get("class", "").split()
    return class_name in class_tokens


def _extract_chat_badge_value(raw_attrs: str, inner_html: str) -> int | None:
    attrs = _parse_attrs(raw_attrs)

    text_without_tags = _HTML_TAG_PATTERN.sub(" ", inner_html)
    parsed_value = _first_value(_to_ints(html_lib.unescape(text_without_tags)))
    if parsed_value is not None:
        return parsed_value

    for attr in ("data-online-count", "data-count", "aria-label", "title"):
        attr_value = attrs.get(attr)
        if not attr_value:
            continue
        parsed_value = _first_value(_to_ints(attr_value))
        if parsed_value is not None:
            return parsed_value
    return None


def _extract_menu_chat_badge_candidate(raw_html: str) -> _Candidate | None:
    saw_chat_tab_container = False
    for container_pattern in _CHAT_BADGE_CONTAINER_PATTERNS:
        for container_match in container_pattern.finditer(raw_html):
            saw_chat_tab_container = True
            container_html = container_match.group(0)
            for badge_match in _CHAT_BADGE_TAG_PATTERN.finditer(container_html):
                close_pattern = re.compile(
                    rf"</\s*{re.escape(badge_match.group('tag'))}\s*>",
                    flags=re.IGNORECASE,
                )
                inner_start = badge_match.end()
                close_match = close_pattern.search(container_html, inner_start)
                inner_html = (
                    container_html[inner_start:close_match.start()]
                    if close_match is not None
                    else ""
                )
                badge_value = _extract_chat_badge_value(
                    badge_match.group("attrs") or "",
                    inner_html,
                )
                if badge_value is None:
                    continue
                return _Candidate(
                    unread_count=badge_value,
                    source="chat-badge:menu-tab",
                    confidence=0.95,
                    priority=120,
                )

    if saw_chat_tab_container:
        return _Candidate(
            unread_count=0,
            source="chat-badge:menu-tab-absent",
            confidence=0.9,
            priority=110,
        )
    return None


def _opening_tag_text_nearby(raw_html: str, offset: int) -> str:
    snippet = raw_html[offset : offset + 120]
    direct_text = snippet.split("<", 1)[0]
    return _WHITESPACE_PATTERN.sub(" ", html_lib.unescape(direct_text)).strip()


def _collect_strict_candidates(raw_html: str) -> list[_Candidate]:
    candidates: list[_Candidate] = []
    for tag_match in _OPENING_TAG_PATTERN.finditer(raw_html):
        attrs = _parse_attrs(tag_match.group("attrs") or "")
        if not attrs:
            continue
        for selector, selector_attrs in _STRICT_SELECTOR_ATTRS:
            if not _selector_matches(selector, attrs):
                continue

            for attr in selector_attrs:
                attr_value = attrs.get(attr)
                if not attr_value:
                    continue
                value = _first_value(_to_ints(attr_value))
                if value is None:
                    continue
                candidates.append(
                    _Candidate(
                        unread_count=value,
                        source=f"{selector}:{attr}",
                        confidence=0.98,
                        priority=100,
                    )
                )

            text_value = _first_value(_to_ints(_opening_tag_text_nearby(raw_html, tag_match.end())))
            if text_value is None:
                continue
            candidates.append(
                _Candidate(
                    unread_count=text_value,
                    source=f"{selector}:text",
                    confidence=0.9,
                    priority=90,
                )
            )
    return candidates


def _strip_markup_for_keyword_search(raw_html: str) -> str:
    text = _SCRIPT_STYLE_TAG_PATTERN.sub(" ", raw_html)
    text = _HTML_TAG_PATTERN.sub(" ", text)
    text = html_lib.unescape(text)
    return _WHITESPACE_PATTERN.sub(" ", text)


def parse_unread_count(html: str) -> ParseResult:
    if _looks_like_login_form(html):
        raise UnreadParseError("Login form detected instead of messages page")

    menu_chat_badge_candidate = _extract_menu_chat_badge_candidate(html)
    if menu_chat_badge_candidate is not None:
        return ParseResult(
            unread_count=menu_chat_badge_candidate.unread_count,
            source=menu_chat_badge_candidate.source,
            confidence=menu_chat_badge_candidate.confidence,
        )

    json_candidate = _extract_json_candidate(html)
    if json_candidate is not None:
        return ParseResult(
            unread_count=json_candidate.unread_count,
            source=json_candidate.source,
            confidence=json_candidate.confidence,
        )

    candidates = _collect_strict_candidates(html)

    stripped_text = _strip_markup_for_keyword_search(html)
    near_match = _NEAR_KEYWORD_PATTERN.search(stripped_text)
    if near_match:
        candidates.append(
            _Candidate(
                unread_count=int(near_match.group(1)),
                source="keyword-near-match",
                confidence=0.35,
                priority=10,
            )
        )

    result = _choose_best(candidates)
    if result is not None:
        return result
    raise UnreadParseError("Could not parse unread message count from HTML")
