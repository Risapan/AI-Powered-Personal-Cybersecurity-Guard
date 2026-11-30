import pytest

from friday_engine.detection import HostKind, UrlParseError, normalize_url


@pytest.mark.parametrize(
    ("raw", "redacted"),
    [
        ("https://Example.COM/", "https://example.com/"),
        ("https://example.com", "https://example.com/"),
        ("https://example.com./a", "https://example.com/a"),  # trailing dot
        ("HTTPS://example.com:443/", "https://example.com/"),  # default port dropped
        ("http://example.com:80/", "http://example.com/"),
        ("http://example.com:443/", "http://example.com:443/"),  # not the default for http
        ("https://example.com:8443/x", "https://example.com:8443/x"),
        ("  https://example.com/  ", "https://example.com/"),
        ("https://example.com/a#frag", "https://example.com/a"),
        ("https://example.com/%7Euser/", "https://example.com/%7Euser/"),
    ],
)
def test_basic_normalization(raw: str, redacted: str) -> None:
    assert normalize_url(raw).redacted() == redacted


def test_secrets_are_removed_from_the_redacted_form() -> None:
    url = normalize_url("https://alice:hunter2@example.com/reset?token=abc123&lang=en#otp=999")
    out = url.redacted()
    assert out == "https://example.com/reset?token&lang"
    for secret in ("alice", "hunter2", "abc123", "999", "@", "#"):
        assert secret not in out
    assert url.had_userinfo


def test_query_keys_are_deduplicated_escaped_and_capped() -> None:
    keys = "&".join(f"k{i}=v" for i in range(100))
    url = normalize_url(f"https://example.com/?a=1&a=2&{keys}&x%20y=1")
    assert url.query_keys[0] == "a"
    assert len(url.query_keys) == 32
    assert normalize_url("https://e.com/?x y=1").query_keys == ("x%20y",)


@pytest.mark.parametrize(
    ("raw", "host", "unicode_host"),
    [
        ("https://bücher.de/", "xn--bcher-kva.de", "bücher.de"),
        ("https://xn--bcher-kva.de/", "xn--bcher-kva.de", "bücher.de"),
        ("https://BÜCHER.de/", "xn--bcher-kva.de", "bücher.de"),
        ("https://例え.テスト/", "xn--r8jz45g.xn--zckzah", "例え.テスト"),
        ("https://例え。テスト/", "xn--r8jz45g.xn--zckzah", "例え.テスト"),  # ideographic dot
        ("https://ｅｘａｍｐｌｅ.com/", "example.com", "example.com"),  # full-width letters
        ("https://pаypal.com/", "xn--pypal-4ve.com", "pаypal.com"),  # Cyrillic а
    ],
)
def test_internationalized_domains(raw: str, host: str, unicode_host: str) -> None:
    url = normalize_url(raw)
    assert url.host == host
    assert url.host_unicode == unicode_host
    assert url.host_kind is HostKind.DOMAIN


@pytest.mark.parametrize(
    ("raw", "host", "obfuscated"),
    [
        ("http://192.0.2.10/", "192.0.2.10", False),
        ("http://3232235777/", "192.168.1.1", True),  # one decimal number
        ("http://0xC0.0xA8.0x01.0x01/", "192.168.1.1", True),  # hex parts
        ("http://0300.0250.01.01/", "192.168.1.1", True),  # octal parts
        ("http://127.1/", "127.0.0.1", True),  # short form
        ("http://0x7f000001/", "127.0.0.1", True),
        ("http://192.0.2.10./", "192.0.2.10", False),
    ],
)
def test_ipv4_hosts_are_read_like_a_browser(raw: str, host: str, obfuscated: bool) -> None:
    url = normalize_url(raw)
    assert url.host_kind is HostKind.IPV4
    assert url.host == host
    assert url.ip_was_obfuscated is obfuscated


@pytest.mark.parametrize(
    ("raw", "host", "redacted"),
    [
        ("http://[::1]/", "::1", "http://[::1]/"),
        ("http://[2001:DB8:0:0:0:0:0:1]:8080/", "2001:db8::1", "http://[2001:db8::1]:8080/"),
        ("http://[::ffff:192.0.2.1]/", "::ffff:192.0.2.1", "http://[::ffff:192.0.2.1]/"),
    ],
)
def test_ipv6_hosts(raw: str, host: str, redacted: str) -> None:
    url = normalize_url(raw)
    assert url.host_kind is HostKind.IPV6
    assert url.host == host
    assert url.redacted() == redacted


def test_backslash_is_treated_like_a_browser_does() -> None:
    # A browser goes to evil.example here, not good.example.
    url = normalize_url("http://evil.example\\@good.example/")
    assert url.host == "evil.example"
    assert not url.had_userinfo


def test_userinfo_that_looks_like_a_site() -> None:
    url = normalize_url("https://www.paypal.com@evil.example/login")
    assert url.host == "evil.example"
    assert url.userinfo_looks_like_host
    assert not normalize_url("https://bob@example.com/").userinfo_looks_like_host


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "example.com",  # no scheme
        "ftp://example.com/",
        "javascript:alert(1)",
        "data:text/html,hi",
        "file:///etc/passwd",
        "http://",
        "http:///path",
        "https://user@/",
        "http://exa mple.com/",
        "http://example.com:99999/",
        "http://example.com:-1/",
        "http://example.com:port/",
        "http://[::1/",
        "http://[not-ipv6]/",
        "http://256.0.0.1/",
        "http://1.2.3.4.5/",
        "http://0x100.0.0.1/",
        "http://1.2.3.09/",  # 09 isn't valid octal
        "http://a..b/",
        "http://" + "a" * 64 + ".com/",
        "http://" + ".".join(["a" * 60] * 5) + "/",  # over 253
        "http://exa\x00mple.com/",
        "http://example.com/\n/x",
        "http://xn--zz.com/",  # bad punycode
        "http://xn--abc-.com/",
        "http://exam%2fple.com/",  # percent-encoded slash in the host
        "http://example.com" + "/a" * 5000,  # too long
    ],
)
def test_malformed_input_is_rejected(raw: str) -> None:
    with pytest.raises(UrlParseError):
        normalize_url(raw)


def test_non_string_is_rejected() -> None:
    with pytest.raises(UrlParseError):
        normalize_url(b"https://example.com/")  # type: ignore[arg-type]


def test_percent_encoded_host_is_decoded() -> None:
    assert normalize_url("http://%65xample.com/").host == "example.com"


def test_original_length_is_kept_for_the_long_url_rule() -> None:
    assert normalize_url("https://e.com/" + "a" * 300).original_length == 314
