import unittest

from nginxvet.parser import Directive, ParseError, parse, tokenize, walk
from nginxvet.rules import analyse_text


class TokenizerTests(unittest.TestCase):
    def test_simple_directive(self):
        self.assertEqual(tokenize("worker_processes auto;"), [("worker_processes", 1), ("auto", 1), (";", 1)])

    def test_comments_are_skipped(self):
        tokens = tokenize("# a comment\nevents { } # trailing")
        self.assertEqual(tokens, [("events", 2), ("{", 2), ("}", 2)])

    def test_hash_inside_quotes_is_kept(self):
        tokens = tokenize('add_header X-A "#not-a-comment";')
        self.assertIn("#not-a-comment", [t for t, _ in tokens])

    def test_escaped_quote_inside_string(self):
        tokens = tokenize('return 200 "say \\"hi\\"";')
        self.assertIn('say "hi"', [t for t, _ in tokens])

    def test_unterminated_quote(self):
        with self.assertRaises(ParseError):
            tokenize('add_header X "abc;')

    def test_line_numbers(self):
        tokens = tokenize("a 1;\n\nb 2;")
        self.assertEqual([line for _, line in tokens], [1, 1, 1, 3, 3, 3])


class ParserTests(unittest.TestCase):
    def test_directive_with_args(self):
        directives = parse("listen 443 ssl;")
        self.assertEqual(directives[0].name, "listen")
        self.assertEqual(directives[0].args, ["443", "ssl"])
        self.assertIsNone(directives[0].block)

    def test_nested_block(self):
        directives = parse("http { server { listen 80; } }")
        self.assertEqual(len(directives), 1)
        http = directives[0]
        self.assertEqual(http.name, "http")
        self.assertEqual(http.children[0].name, "server")
        self.assertEqual(http.children[0].children[0].name, "listen")

    def test_find_helper(self):
        server = parse("server { listen 80; server_name a.test; location / { root /srv; } }")[0]
        self.assertEqual([d.name for d in server.find("location")], ["location"])

    def test_missing_semicolon(self):
        with self.assertRaises(ParseError):
            parse("listen 80")

    def test_unexpected_brace(self):
        with self.assertRaises(ParseError):
            parse("}")

    def test_unterminated_block(self):
        with self.assertRaises(ParseError):
            parse("http { server {")

    def test_stray_semicolon(self):
        with self.assertRaises(ParseError):
            parse(";")

    def test_missing_semicolon_before_brace(self):
        with self.assertRaises(ParseError):
            parse("location / { root /srv }")

    def test_walk_paths(self):
        directives = parse("http { server { listen 443 ssl; } }")
        paths = [(d.name, p) for d, p in walk(directives)]
        names = [name for name, _ in paths]
        self.assertIn("listen", names)
        listen_path = [p for name, p in paths if name == "listen"][0]
        self.assertEqual(listen_path, ("http", "server"))

    def test_walk_location_label(self):
        directives = parse("server { location /api { proxy_pass http://x; } }")
        paths = [p for d, p in walk(directives) if d.name == "proxy_pass"]
        self.assertEqual(paths[0][-1], "location /api")

    def test_line_number_on_block(self):
        directives = parse("\n\nserver {\n}\n")
        self.assertEqual(directives[0].line, 3)


class RuleTests(unittest.TestCase):
    def rules(self, text):
        return [f.rule for f in analyse_text(text)]

    def test_weak_protocols(self):
        self.assertEqual(self.rules("http { server { ssl_protocols TLSv1.1 TLSv1.2; } }"), ["ssl-protocols-weak"])

    def test_modern_protocols_clean(self):
        self.assertEqual(self.rules("http { server { ssl_protocols TLSv1.2 TLSv1.3; } }"), [])

    def test_weak_ciphers(self):
        text = "http { server { ssl_ciphers HIGH:!aNULL:!MD5:RC4-SHA; } }"
        self.assertEqual(self.rules(text), ["ssl-ciphers-weak"])

    def test_good_ciphers_clean(self):
        text = "http { server { ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256'; } }"
        self.assertEqual(self.rules(text), [])

    def test_ssl_without_certificate(self):
        text = "http { server { listen 443 ssl; ssl_protocols TLSv1.2 TLSv1.3; } }"
        self.assertIn("ssl-certificate-missing", self.rules(text))

    def test_ssl_with_certificate_but_missing_headers(self):
        text = (
            "http { server { listen 443 ssl; ssl_protocols TLSv1.2 TLSv1.3; "
            "ssl_certificate /etc/ssl/a.pem; ssl_certificate_key /etc/ssl/a.key; } }"
        )
        rules = self.rules(text)
        self.assertNotIn("ssl-certificate-missing", rules)
        self.assertIn("hsts-missing", rules)
        self.assertIn("csp-missing", rules)

    def test_https_server_with_headers_clean(self):
        text = (
            "http { server { listen 443 ssl; ssl_protocols TLSv1.2 TLSv1.3; "
            "ssl_certificate /etc/ssl/a.pem; ssl_certificate_key /etc/ssl/a.key; "
            "add_header Strict-Transport-Security \"max-age=63072000\" always; "
            "add_header Content-Security-Policy \"default-src 'self'\" always; } }"
        )
        self.assertEqual(self.rules(text), [])

    def test_plain_http_server_has_no_hsts_finding(self):
        self.assertEqual(self.rules("http { server { listen 80; } }"), [])

    def test_ssl_directive_on(self):
        text = "http { server { listen 443; ssl on; ssl_protocols TLSv1.2; } }"
        self.assertIn("ssl-certificate-missing", self.rules(text))

    def test_alias_without_trailing_slash(self):
        text = "server { location /static/ { alias /srv/static; } }"
        self.assertEqual(self.rules(text), ["alias-traversal"])

    def test_alias_with_trailing_slash_clean(self):
        text = "server { location /static/ { alias /srv/static/; } }"
        self.assertEqual(self.rules(text), [])

    def test_alias_variable(self):
        text = "server { location /files/ { alias $root/files/; } }"
        self.assertEqual(self.rules(text), ["alias-traversal"])

    def test_alias_exact_location_clean(self):
        text = "server { location = /favicon.ico { alias /srv/favicon.ico; } }"
        self.assertEqual(self.rules(text), [])

    def test_user_root(self):
        self.assertEqual(self.rules("user root;"), ["user-root"])

    def test_user_www_clean(self):
        self.assertEqual(self.rules("user www-data;"), [])

    def test_autoindex(self):
        self.assertEqual(self.rules("server { location /files/ { autoindex on; } }"), ["autoindex-on"])

    def test_proxy_pass_http(self):
        self.assertEqual(
            self.rules("server { location / { proxy_pass http://backend; } }"), ["proxy-pass-http"]
        )

    def test_proxy_pass_https_clean(self):
        self.assertEqual(
            self.rules("server { location / { proxy_pass https://backend; } }"), []
        )

    def test_proxy_ssl_verify_off(self):
        self.assertEqual(
            self.rules("server { location / { proxy_ssl_verify off; } }"), ["proxy-ssl-verify-off"]
        )

    def test_client_body_unlimited(self):
        self.assertEqual(
            self.rules("server { location / { client_max_body_size 0; } }"), ["client-body-unlimited"]
        )

    def test_client_body_limit_clean(self):
        self.assertEqual(
            self.rules("server { location / { client_max_body_size 10m; } }"), []
        )

    def test_cors_wildcard(self):
        text = 'server { location / { add_header Access-Control-Allow-Origin "*"; } }'
        self.assertEqual(self.rules(text), ["cors-wildcard"])

    def test_cors_specific_origin_clean(self):
        text = 'server { location / { add_header Access-Control-Allow-Origin "https://app.test"; } }'
        self.assertEqual(self.rules(text), [])

    def test_if_in_location(self):
        text = "server { location / { if ($request_method = POST) { return 405; } } }"
        self.assertEqual(self.rules(text), ["if-in-location"])

    def test_if_in_server_clean(self):
        text = "server { if ($host = a.test) { return 301 https://b.test; } }"
        self.assertEqual(self.rules(text), [])

    def test_http_redirect(self):
        text = "server { location / { return 301 http://example.com/; } }"
        self.assertEqual(self.rules(text), ["return-http-redirect"])

    def test_https_redirect_clean(self):
        text = "server { location / { return 301 https://example.com/; } }"
        self.assertEqual(self.rules(text), [])

    def test_server_tokens_unset_no_finding(self):
        self.assertEqual(self.rules("http { server { listen 80; } }"), [])

    def test_server_tokens_off_clean(self):
        self.assertEqual(self.rules("http { server_tokens off; server { listen 80; } }"), [])

    def test_server_tokens_build_clean(self):
        self.assertEqual(self.rules("http { server_tokens build; server { listen 80; } }"), [])

    def test_server_tokens_on(self):
        self.assertEqual(self.rules("http { server_tokens on; server { listen 80; } }"), ["server-tokens-on"])

    def test_no_server_block_no_server_tokens_finding(self):
        self.assertEqual(self.rules("http { client_max_body_size 1m; }"), [])

    def test_access_log_off(self):
        self.assertEqual(self.rules("http { access_log off; }"), ["access-log-off"])

    def test_error_log_off(self):
        self.assertEqual(self.rules("http { error_log off; }"), ["error-log-off"])

    def test_nested_location(self):
        text = "server { location /a { location /a/b { autoindex on; } } }"
        self.assertEqual(self.rules(text), ["autoindex-on"])

    def test_severity_order(self):
        text = "http { server_tokens on; server { location / { autoindex on; } } }"
        findings = analyse_text(text)
        self.assertEqual(findings[0].rule, "autoindex-on")
        self.assertEqual(findings[-1].rule, "server-tokens-on")

    def test_context_names_server(self):
        text = "server { server_name shop.test; location /x { autoindex on; } }"
        finding = analyse_text(text)[0]
        self.assertIn("shop.test", finding.context)

    def test_server_without_name_context(self):
        text = "server { listen 8080; location /x { autoindex on; } }"
        finding = analyse_text(text)[0]
        self.assertIn("listen 8080", finding.context)

    def test_server_without_listen_context(self):
        text = "server { location /x { autoindex on; } }"
        finding = analyse_text(text)[0]
        self.assertIn("server at line 1", finding.context)

    def test_listen_ssl_on_directive_requires_cert(self):
        text = "http { server { listen 443 ssl; ssl_protocols TLSv1.2; ssl_certificate a.pem; "
        text += 'add_header Strict-Transport-Security "max-age=1"; add_header Content-Security-Policy "default-src self"; } }'
        self.assertEqual(self.rules(text), [])


if __name__ == "__main__":
    unittest.main()
