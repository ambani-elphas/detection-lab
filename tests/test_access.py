from ecsnorm.access import parse_line
from ecsnorm.common import UNPARSED_TAG, flatten

UA = "Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0"


def ev(line):
    return flatten(parse_line(line))


def test_combined_format():
    e = ev(f'198.51.100.20 - alice [20/Dec/2026:09:02:31 +0000] "POST /api/cart?id=42 HTTP/1.1" '
           f'201 88 "https://shop.example/" "{UA}"')
    assert e["@timestamp"] == "2026-12-20T09:02:31.000Z"
    assert e["event.category"] == ["web"] and e["event.type"] == ["access"]
    assert e["event.outcome"] == "success"
    assert e["source.ip"] == "198.51.100.20" and e["user.name"] == "alice"
    assert e["http.request.method"] == "POST" and e["http.version"] == "1.1"
    assert e["url.original"] == "/api/cart?id=42"
    assert e["url.path"] == "/api/cart" and e["url.query"] == "id=42"
    assert e["http.response.status_code"] == 201 and e["http.response.body.bytes"] == 88
    assert e["http.request.referrer"] == "https://shop.example/"
    assert e["user_agent.original"] == UA


def test_common_format_without_referrer_or_agent():
    e = ev('192.0.2.9 - - [20/Dec/2026:09:00:00 +0000] "GET /a.JS HTTP/1.0" 200 10')
    assert e["url.extension"] == "js"
    assert "user_agent.original" not in e and "user.name" not in e


def test_error_status_is_a_failure():
    e = ev('203.0.113.45 - - [20/Dec/2026:09:13:02 +0000] "GET /.env HTTP/1.1" 404 153 "-" "zgrab"')
    assert e["event.outcome"] == "failure"


def test_dash_bytes_and_offset_conversion():
    e = ev('198.51.100.63 - - [20/Dec/2026:09:25:30 +0100] "GET /feed.xml HTTP/2.0" 304 - "-" "Feedly"')
    assert e["@timestamp"] == "2026-12-20T08:25:30.000Z"
    assert "http.response.body.bytes" not in e
    assert e["http.version"] == "2.0"


def test_tls_handshake_on_plain_port_is_tagged_not_guessed():
    e = ev(r'192.0.2.31 - - [20/Dec/2026:09:20:44 +0000] "\x16\x03\x01\x00\xA5" 400 157 "-" "-"')
    assert "http_malformed_request" in e["tags"]
    assert "url.original" not in e and "http.request.method" not in e
    assert e["http.response.status_code"] == 400


def test_apache_escaped_quote_cannot_end_the_field():
    # Apache writes a client-sent quote as \" . The User-Agent below tries to
    # close its own field and append a fake status and size.
    e = ev(r'192.0.2.7 - - [20/Dec/2026:09:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" '
           r'"evil\" 500 0 \"x"')
    assert e["http.response.status_code"] == 200
    assert e["user_agent.original"] == 'evil" 500 0 "x'


def test_nginx_hex_escaped_quote_stays_inside_the_agent():
    e = ev(r'198.51.100.62 - - [20/Dec/2026:09:25:00 +0000] "GET /health HTTP/1.1" 200 2 "-" '
           r'"curl/8.11.0\x22 200 1 \x22-"')
    assert e["http.response.status_code"] == 200
    assert e["user_agent.original"].startswith("curl/8.11.0")


def test_extra_trailing_fields_are_allowed():
    e = ev('192.0.2.9 - - [20/Dec/2026:09:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "ua" 0.004 "rid-1"')
    assert e["http.response.status_code"] == 200


def test_non_ip_client_goes_to_address_only():
    e = ev('proxy.internal - - [20/Dec/2026:09:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "ua"')
    assert "source.ip" not in e and e["source.address"] == "proxy.internal"


def test_unparsable_line_is_kept():
    e = ev("not an access log line")
    assert UNPARSED_TAG in e["tags"] and e["event.original"] == "not an access log line"


def test_bad_month_is_unparsed():
    e = ev('192.0.2.9 - - [20/Foo/2026:09:00:00 +0000] "GET / HTTP/1.1" 200 1')
    assert UNPARSED_TAG in e["tags"]
