from datetime import datetime, timezone
from pathlib import Path

from app import NotifierService
from config import Config
from gribu_auth import GribuAuthError
from gribu_client import GribuClientError, GribuResponse
from state_store import StateStore


class FakeGribuClient:
    def __init__(self, responses=None, by_url=None, errors_by_url=None):
        self.responses = list(responses or [])
        self.by_url = {
            key: (list(value) if isinstance(value, list) else [value])
            for key, value in (by_url or {}).items()
        }
        self.errors_by_url = {
            key: (list(value) if isinstance(value, list) else [value])
            for key, value in (errors_by_url or {}).items()
        }
        self.cookie_header = "DATED=1; DATINGSES=1"
        self.calls: list[str] = []

    def fetch_check_page(self, check_url):
        self.calls.append(check_url)

        error_bucket = self.errors_by_url.get(check_url)
        if error_bucket:
            if len(error_bucket) > 1:
                maybe_error = error_bucket.pop(0)
            else:
                maybe_error = error_bucket[0]
            if isinstance(maybe_error, Exception):
                raise maybe_error
            raise GribuClientError(str(maybe_error))

        url_bucket = self.by_url.get(check_url)
        if url_bucket:
            if len(url_bucket) > 1:
                return url_bucket.pop(0)
            return url_bucket[0]

        if not self.responses:
            raise AssertionError(f"No fake responses left for route {check_url!r}")
        if len(self.responses) > 1:
            return self.responses.pop(0)
        return self.responses[0]

    def export_cookie_header(self):
        return self.cookie_header


class FakeGribuAuthenticator:
    def __init__(self, outcomes=None):
        self.outcomes = list(outcomes or [])
        self.calls = []

    def authenticate(self, login_id, login_password):
        self.calls.append((login_id, login_password))
        if not self.outcomes:
            return
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome


class FakeTelegramClient:
    def __init__(self):
        self.sent = []

    def send_message(self, chat_id, text, reply_markup=None):
        self.sent.append({"chat_id": chat_id, "text": text, "reply_markup": reply_markup})


def _make_config(
    tmp_path: Path,
    *,
    check_url: str = "/lv/messages",
    check_url_candidates: tuple[str, ...] = ("/lv/messages",),
    parse_min_confidence_baseline: float = 0.8,
    parse_min_confidence_update: float = 0.7,
    parse_min_confidence_route_selection: float = 0.7,
) -> Config:
    return Config(
        telegram_bot_token="token",
        telegram_chat_id=111,
        gribu_base_url="https://www.gribu.lv",
        gribu_check_url=check_url,
        gribu_check_url_candidates=check_url_candidates,
        gribu_login_id="demo@example.com",
        gribu_login_password="secret",
        gribu_login_path="/pieslegties",
        gribu_cookie_header="a=b",
        check_interval_sec=60,
        check_interval_fast_sec=20,
        check_interval_idle_sec=60,
        check_interval_error_backoff_max_sec=180,
        state_file=(tmp_path / "state.json"),
        http_timeout_sec=10,
        error_alert_cooldown_sec=1800,
        telegram_api_base_url="https://api.telegram.org",
        telegram_nav_buttons_enabled=True,
        env_file_path=(tmp_path / ".env"),
        daemon_lock_file=(tmp_path / "daemon.lock"),
        watchdog_check_sec=10,
        watchdog_stale_sec=120,
        supervisor_restart_base_sec=2,
        supervisor_restart_max_sec=30,
        parse_low_confidence_delta_limit=20,
        route_discovery_ttl_sec=21600,
        parse_min_confidence_baseline=parse_min_confidence_baseline,
        parse_min_confidence_update=parse_min_confidence_update,
        parse_min_confidence_route_selection=parse_min_confidence_route_selection,
    )


def _prime_route(store: StateStore, check_url: str = "/lv/messages") -> None:
    store.patch(
        {
            "resolved_check_url": check_url,
            "route_discovery_last_ts": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "route_discovery_last_result": f"selected:{check_url}:seed:1.00",
            "route_discovery_last_candidates": [],
        }
    )


def _message_html(count: int) -> str:
    return f'<div data-header-notification-count data-count="{count}"></div>'


def _chat_badge_menu_html(count: int) -> str:
    return (
        "<li class='header__top-left-group-item header__top-left-group-item_chat'>"
        "<a href='/cats' class='header__bottom-row-link'>"
        "<span class='header__counter-inner'>"
        "<span class='online-counter online-counter_header'>"
        f"<sup class='online-counter__count'>{count}</sup>"
        "</span>"
        "</span>"
        "</a>"
        "</li>"
    )


def _chat_badge_absent_html() -> str:
    return (
        "<li class='header__top-left-group-item header__top-left-group-item_chat'>"
        "<a href='/cats' class='header__bottom-row-link _active'>"
        "<span class='header__bottom-row-name_optional'>Čats</span>"
        "</a>"
        "</li>"
    )


def _keyword_message_html(count: int) -> str:
    return f"<html><body><p>Unread messages: {count}</p></body></html>"


def test_first_check_sets_baseline_without_alert(tmp_path: Path):
    config = _make_config(tmp_path)
    store = StateStore(config.state_file)
    _prime_route(store, config.gribu_check_url)
    gribu = FakeGribuClient(
        responses=[
            GribuResponse(status_code=200, url="https://www.gribu.lv/lv/messages", text=_message_html(2)),
        ]
    )
    telegram = FakeTelegramClient()
    auth = FakeGribuAuthenticator()
    service = NotifierService(config, store, gribu, auth, telegram)

    result = service.run_check(force=True)
    state = store.load()
    assert result == "baseline_set:2"
    assert state["last_unread"] == 2
    assert state["last_success_ts"] is not None
    assert state["fetch_duration_ms"] is not None
    assert state["parse_duration_ms"] is not None
    assert telegram.sent == []


def test_increase_triggers_alert(tmp_path: Path):
    config = _make_config(tmp_path)
    store = StateStore(config.state_file)
    _prime_route(store, config.gribu_check_url)
    store.patch({"enabled": True, "paused_reason": "none", "last_unread": 2})
    gribu = FakeGribuClient(
        responses=[
            GribuResponse(status_code=200, url="https://www.gribu.lv/lv/messages", text=_message_html(5)),
        ]
    )
    telegram = FakeTelegramClient()
    auth = FakeGribuAuthenticator()
    service = NotifierService(config, store, gribu, auth, telegram)

    result = service.run_check(force=False)
    assert result == "notified:2->5"
    assert len(telegram.sent) == 1
    assert "Unread increased: 2 -> 5" in telegram.sent[0]["text"]


def test_decrease_does_not_trigger_alert(tmp_path: Path):
    config = _make_config(tmp_path)
    store = StateStore(config.state_file)
    _prime_route(store, config.gribu_check_url)
    store.patch({"enabled": True, "paused_reason": "none", "last_unread": 5})
    gribu = FakeGribuClient(
        responses=[
            GribuResponse(status_code=200, url="https://www.gribu.lv/lv/messages", text=_message_html(1)),
        ]
    )
    telegram = FakeTelegramClient()
    auth = FakeGribuAuthenticator()
    service = NotifierService(config, store, gribu, auth, telegram)

    result = service.run_check(force=False)
    assert result == "no_change:5->1"
    assert telegram.sent == []
    assert store.load()["last_unread"] == 1


def test_session_expiry_triggers_auto_reauth_and_recovers(tmp_path: Path):
    config = _make_config(tmp_path)
    store = StateStore(config.state_file)
    _prime_route(store, config.gribu_check_url)
    store.patch({"enabled": True, "paused_reason": "none"})
    login_like_html = '<form data-login-form><input type="password" name="login"></form>'
    gribu = FakeGribuClient(
        responses=[
            GribuResponse(status_code=200, url="https://www.gribu.lv/login", text=login_like_html),
            GribuResponse(status_code=200, url="https://www.gribu.lv/lv/messages", text=_message_html(3)),
        ]
    )
    telegram = FakeTelegramClient()
    auth = FakeGribuAuthenticator(outcomes=[None])
    service = NotifierService(config, store, gribu, auth, telegram)

    result = service.run_check(force=False)
    state = store.load()
    assert result == "baseline_set:3"
    assert state["enabled"] is True
    assert state["paused_reason"] == "none"
    assert auth.calls == [("demo@example.com", "secret")]
    assert telegram.sent == []


def test_session_expiry_alerts_and_pauses_when_reauth_fails(tmp_path: Path):
    config = _make_config(tmp_path)
    store = StateStore(config.state_file)
    _prime_route(store, config.gribu_check_url)
    store.patch({"enabled": True, "paused_reason": "none"})
    login_like_html = '<form data-login-form><input type="password" name="login"></form>'
    gribu = FakeGribuClient(
        responses=[
            GribuResponse(status_code=200, url="https://www.gribu.lv/login", text=login_like_html),
        ]
    )
    telegram = FakeTelegramClient()
    auth = FakeGribuAuthenticator(outcomes=[GribuAuthError("bad credentials")])
    service = NotifierService(config, store, gribu, auth, telegram)

    result = service.run_check(force=False)
    state = store.load()
    assert result == "session_expired"
    assert state["enabled"] is False
    assert state["paused_reason"] == "session_expired"
    assert len(telegram.sent) == 1
    assert "session appears expired" in telegram.sent[0]["text"]


def test_command_reauth_resumes_paused_checks(tmp_path: Path):
    config = _make_config(tmp_path)
    store = StateStore(config.state_file)
    _prime_route(store, config.gribu_check_url)
    store.patch({"enabled": False, "paused_reason": "session_expired"})
    gribu = FakeGribuClient([])
    telegram = FakeTelegramClient()
    auth = FakeGribuAuthenticator(outcomes=[None])
    service = NotifierService(config, store, gribu, auth, telegram)

    result = service.command_reauth()
    state = store.load()
    assert result == "Reauth successful. Checks resumed."
    assert state["enabled"] is True
    assert state["paused_reason"] == "none"


def test_low_confidence_baseline_is_rejected(tmp_path: Path):
    config = _make_config(tmp_path)
    store = StateStore(config.state_file)
    _prime_route(store, config.gribu_check_url)
    gribu = FakeGribuClient(
        responses=[
            GribuResponse(
                status_code=200,
                url="https://www.gribu.lv/lv/messages",
                text=_keyword_message_html(11),
            ),
        ]
    )
    telegram = FakeTelegramClient()
    auth = FakeGribuAuthenticator()
    service = NotifierService(config, store, gribu, auth, telegram)

    result = service.run_check(force=True)
    state = store.load()
    assert result == "low_confidence_baseline_rejected"
    assert state["last_unread"] is None
    assert state["low_confidence_streak"] == 1
    assert state["last_parse_source"] == "keyword-near-match"
    assert state["last_parse_confidence"] < config.parse_min_confidence_baseline


def test_low_confidence_update_is_rejected(tmp_path: Path):
    config = _make_config(tmp_path)
    store = StateStore(config.state_file)
    _prime_route(store, config.gribu_check_url)
    store.patch({"enabled": True, "paused_reason": "none", "last_unread": 2})
    gribu = FakeGribuClient(
        responses=[
            GribuResponse(
                status_code=200,
                url="https://www.gribu.lv/lv/messages",
                text=_keyword_message_html(100),
            ),
        ]
    )
    telegram = FakeTelegramClient()
    auth = FakeGribuAuthenticator()
    service = NotifierService(config, store, gribu, auth, telegram)

    result = service.run_check(force=False)
    state = store.load()
    assert result == "low_confidence_update_rejected"
    assert state["last_unread"] == 2
    assert state["low_confidence_streak"] == 1
    assert state["last_parse_source"] == "keyword-near-match"
    assert state["last_parse_confidence"] < config.parse_min_confidence_update


def test_route_resolver_selects_best_confident_candidate(tmp_path: Path):
    candidates = ("/fallback", "/json", "/strict")
    config = _make_config(
        tmp_path,
        check_url="/fallback",
        check_url_candidates=candidates,
        parse_min_confidence_route_selection=0.7,
    )
    store = StateStore(config.state_file)
    gribu = FakeGribuClient(
        by_url={
            "/fallback": GribuResponse(status_code=404, url="https://www.gribu.lv/fallback", text="Not found"),
            "/json": GribuResponse(
                status_code=200,
                url="https://www.gribu.lv/json",
                text='<script>window.boot={"newMessagesCount":5};</script>',
            ),
            "/strict": GribuResponse(
                status_code=200,
                url="https://www.gribu.lv/strict",
                text=_message_html(7),
            ),
        }
    )
    telegram = FakeTelegramClient()
    auth = FakeGribuAuthenticator()
    service = NotifierService(config, store, gribu, auth, telegram)

    result = service.run_check(force=True)
    state = store.load()

    assert result == "baseline_set:7"
    assert state["resolved_check_url"] == "/strict"
    assert state["route_discovery_last_result"].startswith("selected:/strict:")
    assert len(state["route_discovery_last_candidates"]) == len(candidates)
    assert gribu.calls[:3] == list(candidates)
    assert gribu.calls[3] == "/strict"


def test_route_resolver_selects_cats_chat_badge_candidate(tmp_path: Path):
    candidates = ("/zinas", "/cats", "/messages")
    config = _make_config(
        tmp_path,
        check_url="/zinas",
        check_url_candidates=candidates,
        parse_min_confidence_route_selection=0.7,
    )
    store = StateStore(config.state_file)
    gribu = FakeGribuClient(
        by_url={
            "/zinas": GribuResponse(
                status_code=200,
                url="https://www.gribu.lv/zinas",
                text=_keyword_message_html(5),
            ),
            "/cats": GribuResponse(
                status_code=200,
                url="https://www.gribu.lv/cats",
                text=_chat_badge_menu_html(4),
            ),
            "/messages": GribuResponse(status_code=404, url="https://www.gribu.lv/messages", text="Not found"),
        }
    )
    telegram = FakeTelegramClient()
    auth = FakeGribuAuthenticator()
    service = NotifierService(config, store, gribu, auth, telegram)

    result = service.run_check(force=True)
    state = store.load()

    assert result == "baseline_set:4"
    assert state["resolved_check_url"] == "/cats"
    assert state["route_discovery_last_result"].startswith("selected:/cats:")
    assert state["last_parse_source"] == "chat-badge:menu-tab"
    assert state["last_parse_confidence"] >= 0.9
    assert "error: route_resolution_failed" not in str(state.get("last_check_result"))


def test_route_resolver_prefers_primary_route_when_chat_badge_confidence_ties(tmp_path: Path):
    candidates = ("/cats", "/zinas")
    config = _make_config(
        tmp_path,
        check_url="/cats",
        check_url_candidates=candidates,
        parse_min_confidence_route_selection=0.7,
    )
    store = StateStore(config.state_file)
    gribu = FakeGribuClient(
        by_url={
            "/cats": GribuResponse(
                status_code=200,
                url="https://www.gribu.lv/cats",
                text=_chat_badge_absent_html(),
            ),
            "/zinas": GribuResponse(
                status_code=200,
                url="https://www.gribu.lv/zinas",
                text=_chat_badge_absent_html(),
            ),
        }
    )
    telegram = FakeTelegramClient()
    auth = FakeGribuAuthenticator()
    service = NotifierService(config, store, gribu, auth, telegram)

    result = service.run_check(force=True)
    state = store.load()

    assert result == "baseline_set:0"
    assert state["resolved_check_url"] == "/cats"
    assert state["route_discovery_last_result"].startswith("selected:/cats:")


def test_route_resolver_failure_returns_error_without_mutating_baseline(tmp_path: Path):
    candidates = ("/low", "/missing")
    config = _make_config(
        tmp_path,
        check_url="/low",
        check_url_candidates=candidates,
        parse_min_confidence_route_selection=0.7,
    )
    store = StateStore(config.state_file)
    store.patch({"last_unread": 4})
    gribu = FakeGribuClient(
        by_url={
            "/low": GribuResponse(
                status_code=200,
                url="https://www.gribu.lv/low",
                text=_keyword_message_html(9),
            ),
            "/missing": GribuResponse(status_code=404, url="https://www.gribu.lv/missing", text="not found"),
        }
    )
    telegram = FakeTelegramClient()
    auth = FakeGribuAuthenticator()
    service = NotifierService(config, store, gribu, auth, telegram)

    result = service.run_check(force=True)
    state = store.load()

    assert result == "error: route_resolution_failed"
    assert state["last_unread"] == 4
    assert state["resolved_check_url"] is None
    assert state["route_discovery_last_result"] == "no_candidate_above_threshold"
    assert len(state["route_discovery_last_candidates"]) == len(candidates)
