import pytest

from unread_parser import UnreadParseError, parse_unread_count


def test_parse_chat_badge_from_desktop_menu_tab():
    html = (
        "<li class='header__top-left-group-item header__top-left-group-item_chat'>"
        "<a href='/cats' class='header__bottom-row-link'>"
        "<span class='header__counter-inner'>"
        "<span class='online-counter online-counter_header'>"
        "<sup class='online-counter__count'>3</sup>"
        "</span>"
        "</span>"
        "</a>"
        "</li>"
    )
    result = parse_unread_count(html)
    assert result.unread_count == 3
    assert result.source == "chat-badge:menu-tab"
    assert result.confidence >= 0.95


def test_parse_chat_badge_from_mobile_menu_button():
    html = (
        "<a class='header__mobile-chat-button button button_wide'>"
        "<span class='button__title'>Čats</span>"
        "<span class='header__mobile-chat-cnt online-counter online-counter_mini'>"
        "<span class='online-counter__count'>7</span>"
        "</span>"
        "</a>"
    )
    result = parse_unread_count(html)
    assert result.unread_count == 7
    assert result.source == "chat-badge:menu-tab"
    assert result.confidence >= 0.95


def test_parse_chat_badge_uses_attribute_when_text_is_empty():
    html = (
        "<li class='header__top-left-group-item header__top-left-group-item_chat'>"
        "<a href='/cats'>"
        "<span class='header__counter-inner'>"
        "<span class='online-counter'>"
        "<sup class='online-counter__count' data-online-count='11'></sup>"
        "</span>"
        "</span>"
        "</a>"
        "</li>"
    )
    result = parse_unread_count(html)
    assert result.unread_count == 11
    assert result.source == "chat-badge:menu-tab"
    assert result.confidence >= 0.95


def test_parse_chat_badge_absent_means_zero():
    html = (
        "<li class='header__top-left-group-item header__top-left-group-item_chat'>"
        "<a href='/cats' class='header__bottom-row-link _active'>"
        "<span class='header__bottom-row-name_optional'>Čats</span>"
        "</a>"
        "</li>"
    )
    result = parse_unread_count(html)
    assert result.unread_count == 0
    assert result.source == "chat-badge:menu-tab-absent"
    assert result.confidence >= 0.9


def test_parse_chat_badge_ignores_unrelated_online_counter_outside_chat_tab():
    html = (
        "<html><body>"
        "<span class='online-counter__count'>654</span>"
        "<li class='header__top-left-group-item header__top-left-group-item_chat'>"
        "<a href='/cats' class='header__bottom-row-link _active'>"
        "<span class='header__bottom-row-name_optional'>Čats</span>"
        "</a>"
        "</li>"
        "</body></html>"
    )
    result = parse_unread_count(html)
    assert result.unread_count == 0
    assert result.source == "chat-badge:menu-tab-absent"


def test_parse_from_selector_data_count():
    html = '<div data-header-notification-count data-count="7"></div>'
    result = parse_unread_count(html)
    assert result.unread_count == 7
    assert result.confidence > 0.9


def test_parse_from_keyword_line():
    html = "<html><body><p>Unread messages: 12</p></body></html>"
    result = parse_unread_count(html)
    assert result.unread_count == 12
    assert result.source == "keyword-near-match"
    assert result.confidence < 0.5


def test_parse_from_json_pattern():
    html = '<script>window.boot={"newMessagesCount":3};</script>'
    result = parse_unread_count(html)
    assert result.unread_count == 3
    assert result.source.startswith("json:")
    assert result.confidence > 0.9


def test_parse_prefers_high_confidence_signal_over_keyword_fallback():
    html = (
        "<html><body>"
        "<p>Unread messages: 88</p>"
        '<script>window.boot={"newMessagesCount":3};</script>'
        "</body></html>"
    )
    result = parse_unread_count(html)
    assert result.unread_count == 3
    assert result.source.startswith("json:")


def test_parse_prefers_chat_badge_over_other_high_confidence_signals():
    html = (
        "<html><body>"
        "<li class='header__top-left-group-item header__top-left-group-item_chat'>"
        "<a href='/cats'><sup class='online-counter__count'>6</sup></a>"
        "</li>"
        '<div data-header-notification-count data-count="14"></div>'
        '<script>window.boot={"newMessagesCount":9};</script>'
        "</body></html>"
    )
    result = parse_unread_count(html)
    assert result.unread_count == 6
    assert result.source == "chat-badge:menu-tab"
    assert result.confidence >= 0.95


def test_parse_ignores_noisy_small_numbers_when_strict_counter_exists():
    html = (
        "<html><body>"
        "<p>Unread messages: 1</p>"
        "<p>Online: 2</p>"
        '<div data-header-notification-count data-count="31"></div>'
        "</body></html>"
    )
    result = parse_unread_count(html)
    assert result.unread_count == 31
    assert result.source == "[data-header-notification-count]:data-count"


def test_parse_keyword_fallback_ignores_script_and_style_noise():
    html = (
        "<html><head>"
        "<script>var unread='Unread messages: 999';</script>"
        "<style>.banner::after { content: 'messages 888'; }</style>"
        "</head><body><p>Unread messages: 12</p></body></html>"
    )
    result = parse_unread_count(html)
    assert result.unread_count == 12
    assert result.source == "keyword-near-match"


def test_parse_large_html_keyword_fallback_stays_correct():
    repeated = "<div><span>noise</span><span>123</span></div>" * 500
    html = (
        "<html><body>"
        f"{repeated}"
        "<p>Unread messages: 42</p>"
        f"{repeated}"
        "</body></html>"
    )
    result = parse_unread_count(html)
    assert result.unread_count == 42
    assert result.source == "keyword-near-match"


def test_parse_raises_for_login_form_page():
    html = (
        "<html><body><form>"
        '<input type="text" name="login[email]">'
        '<input type="password" name="login[password]">'
        "</form></body></html>"
    )
    with pytest.raises(UnreadParseError):
        parse_unread_count(html)


def test_parse_raises_when_no_count():
    html = "<html><body><h1>No counters here</h1></body></html>"
    with pytest.raises(UnreadParseError):
        parse_unread_count(html)
