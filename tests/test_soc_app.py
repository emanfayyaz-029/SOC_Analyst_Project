"""
Automated tests for SOC_app.py.

Run from the project folder:   python -m pytest -q

No real API keys or internet access are needed: Gemini, AbuseIPDB, VirusTotal,
Discord, Slack and SMTP are all replaced with mocks.  The tests cover every
assignment feature plus the end-to-end Streamlit UI (via streamlit.testing.AppTest).
"""
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
APP_FILE = ROOT / "SOC_app.py"

import SOC_app as app  # noqa: E402  (import after sys.path tweak)


# ---------------------------------------------------------------- fixtures
SECRET_ENV = [
    "DISCORD_WEBHOOK_URL", "SLACK_WEBHOOK_URL", "SMTP_HOST", "SMTP_PORT", "SMTP_USER",
    "SMTP_PASSWORD", "ALERT_EMAIL_TO", "ALERT_EMAIL_FROM", "ABUSEIPDB_API_KEY",
    "VIRUSTOTAL_API_KEY", "GOOGLE_API_KEY", "GEMINI_INPUT_PRICE_PER_M",
    "GEMINI_OUTPUT_PRICE_PER_M", "DEMO_ADMIN_PASSWORD", "DEMO_ANALYST_PASSWORD",
]


@pytest.fixture(autouse=True)
def clean_env(monkeypatch, tmp_path):
    """Every test gets an empty database and no real secrets from the machine."""
    for name in SECRET_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SOC_DB_PATH", str(tmp_path / "test_history.db"))
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    app.init_db()


def fake_response(payload: dict | str, prompt_tokens=120, out_tokens=60, thoughts=0):
    text = payload if isinstance(payload, str) else json.dumps(payload)
    usage = SimpleNamespace(prompt_token_count=prompt_tokens,
                            candidates_token_count=out_tokens,
                            thoughts_token_count=thoughts)
    return SimpleNamespace(text=text, usage_metadata=usage)


def attack_payload(**over):
    base = {
        "classification": "Malicious", "attack_type": "Brute Force", "severity": "High",
        "confidence": 95, "mitre_tactic": "Credential Access",
        "mitre_technique_id": "T1110", "mitre_technique_name": "Brute Force",
        "indicators": ["Repeated failures for USER_01", "Source IP_01"],
        "reason": "USER_01 failed repeatedly from IP_01, then succeeded.",
        "recommended_action": "Block IP_01 and reset the password of USER_01.",
        "investigation_steps": ["Check other logins from IP_01"],
    }
    base.update(over)
    return base


class FakeGemini:
    """Stands in for genai.Client and records every prompt it receives."""

    def __init__(self, payload=None, **kw):
        self.prompts = []
        self.payload = payload or attack_payload()
        self.kw = kw
        self.models = SimpleNamespace(generate_content=self._generate)

    def _generate(self, model, contents, config):
        self.prompts.append(contents)
        return fake_response(self.payload, **self.kw)

    def __call__(self, api_key=None):  # used as the Client(...) constructor
        return self


def base_cfg(**over):
    cfg = {"model": "gemini-2.5-flash", "api_key": "test-key", "extra_terms": [],
           "delay": 0, "alerts_on": False, "alert_channels": [], "mask_alerts": False,
           "max_alerts": 10, "ti_on": False, "ti_provider": "AbuseIPDB"}
    cfg.update(over)
    return cfg


# ======================================================= FEATURE 1: MASKING
class TestMasking:
    def test_assignment_examples(self):
        m = app.DataMasker()
        out = m.mask("User: admin logged in from 192.168.1.25")
        assert "USER_01" in out and "IP_01" in out
        assert "admin" not in out and "192.168.1.25" not in out

    def test_roundtrip_and_consistency(self):
        m = app.DataMasker()
        a = m.mask("LOGIN FAILED - User: admin - IP: 185.73.21.44")
        b = m.mask("LOGIN SUCCESS - User: admin - IP: 185.73.21.44")
        assert a.replace("FAILED", "SUCCESS") == b            # same value -> same placeholder
        assert m.restore(a) == "LOGIN FAILED - User: admin - IP: 185.73.21.44"

    @pytest.mark.parametrize("line,user,ip", [
        ("Failed password for invalid user oracle from 203.0.113.9 port 22", "oracle", "203.0.113.9"),
        ("Accepted publickey for ubuntu from 198.51.100.7 port 4444", "ubuntu", "198.51.100.7"),
        ("sudo:   jsmith : TTY=pts/0 ; COMMAND=/bin/ls", "jsmith", None),
        ("LOGIN SUCCESS - Sara", "Sara", None),
        ("TargetUserName: contoso_admin logon type 3", "contoso_admin", None),
        ("session opened for user deploy by (uid=0)", "deploy", None),
    ])
    def test_many_log_formats(self, line, user, ip):
        out = app.DataMasker().mask(line)
        assert user not in out
        if ip:
            assert ip not in out

    def test_email_and_ipv6(self):
        out = app.DataMasker().mask("mail bob@corp.com from 2001:db8::1")
        assert "bob@corp.com" not in out and "2001:db8::1" not in out
        assert "EMAIL_01" in out and "IP_01" in out

    def test_does_not_mangle_times_or_versions(self):
        text = "at 12:30:45 server v1.2.3.4.5 started"
        assert app.DataMasker().mask(text) == text

    def test_extra_terms_and_batch_consistency(self):
        m = app.DataMasker(["finance-db"])
        assert "finance-db" not in m.mask("connect to finance-db now")
        m2 = app.DataMasker()
        m2.mask("User: alice failed")
        assert "alice" not in m2.mask("something else about alice happened")  # learned earlier

    def test_case_insensitive(self):
        m = app.DataMasker()
        m.mask("User: admin")
        assert "ADMIN" not in m.mask("ADMIN opened a shell")

    def test_restore_nested_and_unknown_placeholder(self):
        m = app.DataMasker()
        m.mask("User: admin from 8.8.4.4")
        obj = {"a": "USER_01 at IP_01", "b": ["IP_01", {"c": "user_01"}], "n": 5, "x": "IP_09"}
        back = m.restore_obj(obj)
        assert back["a"] == "admin at 8.8.4.4"
        assert back["b"][0] == "8.8.4.4" and back["b"][1]["c"] == "admin"
        assert back["n"] == 5 and back["x"] == "IP_09"       # unknown placeholder untouched

    def test_gemini_never_sees_real_values(self):
        fake = FakeGemini()
        with mock.patch.object(app.genai, "Client", fake):
            rec = app.process_log("LOGIN FAILED - User: admin - IP: 185.73.21.44", base_cfg(),
                                  app.DataMasker(), "single", "tester")
        prompt = fake.prompts[0]
        assert "admin" not in prompt.split("Security Log:")[1]
        assert "185.73.21.44" not in prompt
        assert "USER_01" in prompt and "IP_01" in prompt
        # ... but the dashboard result has the real values back
        assert "admin" in rec["reason"] and "185.73.21.44" in rec["reason"]
        assert "IP_01" not in rec["reason"] and "USER_01" not in rec["reason"]
        assert any("185.73.21.44" in i for i in rec["indicators"])


# ================================================== GEMINI + FEATURE 6 COST
class TestGeminiAndCost:
    def test_tokens_and_cost(self):
        fake = FakeGemini(prompt_tokens=1000, out_tokens=400, thoughts=100)
        with mock.patch.object(app.genai, "Client", fake):
            res, usage = app.analyze_log("x", "gemini-2.5-flash", "k")
        assert res["classification"] == "Malicious"
        assert usage["input_tokens"] == 1000
        assert usage["output_tokens"] == 500                     # 400 + 100 thinking tokens
        expected = 1000 / 1e6 * 0.30 + 500 / 1e6 * 2.50
        assert usage["cost_usd"] == pytest.approx(expected)

    def test_pricing_table_and_env_override(self, monkeypatch):
        assert app.estimate_cost("gemini-2.5-flash-lite", 1_000_000, 1_000_000) == pytest.approx(0.50)
        assert app.estimate_cost("gemini-2.5-pro", 1_000_000, 0) == pytest.approx(1.25)
        assert app.get_pricing("some-new-model")[2] is False
        monkeypatch.setenv("GEMINI_INPUT_PRICE_PER_M", "2")
        monkeypatch.setenv("GEMINI_OUTPUT_PRICE_PER_M", "12")
        assert app.estimate_cost("some-new-model", 1_000_000, 1_000_000) == pytest.approx(14.0)

    def test_retry_on_rate_limit_then_success(self):
        calls = {"n": 0}
        err = Exception("quota")
        err.code = 429

        def gen(model, contents, config):
            calls["n"] += 1
            if calls["n"] < 3:
                raise err
            return fake_response(attack_payload())
        client = SimpleNamespace(models=SimpleNamespace(generate_content=gen))
        with mock.patch.object(app.genai, "Client", lambda api_key=None: client), \
                mock.patch.object(app.time, "sleep") as slept:
            res, _ = app.analyze_log("x", "gemini-2.5-flash", "k")
        assert res["classification"] == "Malicious" and calls["n"] == 3
        assert slept.call_count == 2

    def test_non_retryable_error_returns_error_result(self):
        err = Exception("API key not valid")
        err.code = 400

        def gen(model, contents, config):
            raise err
        client = SimpleNamespace(models=SimpleNamespace(generate_content=gen))
        with mock.patch.object(app.genai, "Client", lambda api_key=None: client):
            res, usage = app.analyze_log("x", "gemini-2.5-flash", "k")
        assert res["classification"] == "Error" and "API key" in res["reason"]
        assert usage["cost_usd"] == 0

    def test_bad_json_is_error_but_tokens_are_counted(self):
        fake = FakeGemini(payload="this is not json", prompt_tokens=50, out_tokens=10)
        with mock.patch.object(app.genai, "Client", fake):
            res, usage = app.analyze_log("x", "gemini-2.5-flash", "k")
        assert res["classification"] == "Error"
        assert usage["input_tokens"] == 50

    def test_json_in_code_fence_and_normalisation(self):
        fenced = "```json\n" + json.dumps(attack_payload(severity="high", confidence="87%",
                                                         classification="malicious")) + "\n```"
        fake = FakeGemini(payload=fenced)
        with mock.patch.object(app.genai, "Client", fake):
            res, _ = app.analyze_log("x", "gemini-2.5-flash", "k")
        assert res["severity"] == "High" and res["confidence"] == 87
        assert res["classification"] == "Malicious"

    def test_missing_key(self, monkeypatch):
        monkeypatch.delenv("GEMINI_API_KEY", raising=False)
        res, _ = app.analyze_log("x", "gemini-2.5-flash", "")
        assert res["classification"] == "Error" and "GEMINI_API_KEY" in res["reason"]


# =================================================== FEATURE 4: SQLITE
class TestDatabase:
    def _rec(self, **over):
        rec = attack_payload()
        rec.update({"log_line": "some log", "true_label": "", "model": "m", "threat_intel": [],
                    "alert_status": "n/a", "input_tokens": 10, "output_tokens": 5,
                    "cost_usd": 0.001})
        rec.update(over)
        return rec

    def test_records_persist_after_restart(self):
        rid = app.save_investigation(self._rec(log_line="persist me"), "admin", "single")
        # a "restart" = brand-new connection to the same file
        rows = app.query_investigations()
        assert [r["log_line"] for r in rows] == ["persist me"] and rows[0]["inv_id"] == rid
        assert Path(app.get_db_path()).exists()

    def test_default_db_name(self, monkeypatch):
        monkeypatch.delenv("SOC_DB_PATH")
        assert Path(app.get_db_path()).name == "soc_history.db"

    def test_filters_and_counts(self):
        app.save_investigation(self._rec(severity="Critical", attack_type="SQLi"), "a", "s")
        app.save_investigation(self._rec(severity="Low", classification="Normal"), "a", "s")
        assert app.count_investigations() == 2
        assert app.count_investigations(severities=["Critical"]) == 1
        assert app.count_investigations(search="sqli") == 1
        assert app.count_high_critical() == 1
        totals = app.db_usage_totals()
        assert totals["input"] == 20 and totals["output"] == 10

    def test_false_positive_feedback(self):
        rid = app.save_investigation(self._rec(), "a", "s")
        assert app.count_corrections() == 0
        assert app.mark_false_positive(rid, "analyst", app.ROLE_JUNIOR) is True
        assert app.mark_false_positive(rid, "analyst", app.ROLE_JUNIOR) is False  # no double count
        assert app.count_corrections() == 1 and rid in app.get_fp_ids()
        assert app.query_investigations(fp_only=True)[0]["inv_id"] == rid
        app.unmark_false_positive(rid, app.ROLE_JUNIOR)
        assert app.count_corrections() == 0 and rid not in app.get_fp_ids()

    def test_fp_on_missing_record(self):
        with pytest.raises(ValueError):
            app.mark_false_positive(999, "a", app.ROLE_ADMIN)

    def test_corrections_survive_history_deletion_unless_requested(self):
        rid = app.save_investigation(self._rec(), "a", "s")
        app.mark_false_positive(rid, "a", app.ROLE_ADMIN)
        app.delete_all_history(app.ROLE_ADMIN)
        assert app.count_investigations() == 0 and app.count_corrections() == 1
        app.delete_all_history(app.ROLE_ADMIN, also_corrections=True)
        assert app.count_corrections() == 0


# ====================================================== BONUS: RBAC / AUTH
class TestRBAC:
    def test_demo_users_and_hashing(self):
        assert app.authenticate("admin", "Admin@12345")["role"] == app.ROLE_ADMIN
        assert app.authenticate("analyst", "Analyst@12345")["role"] == app.ROLE_JUNIOR
        assert app.authenticate("admin", "wrong") is None
        assert app.authenticate("nobody", "x") is None
        with app.db_conn() as c:
            row = c.execute("SELECT * FROM users WHERE username='admin'").fetchone()
        assert "Admin@12345" not in row["password_hash"] and len(row["salt"]) == 32

    def test_permission_matrix(self):
        assert app.has_permission(app.ROLE_ADMIN, "download_pdf")
        assert app.has_permission(app.ROLE_ADMIN, "delete_history")
        assert app.has_permission(app.ROLE_JUNIOR, "view_dashboard")
        assert app.has_permission(app.ROLE_JUNIOR, "view_history")
        assert not app.has_permission(app.ROLE_JUNIOR, "download_pdf")
        assert not app.has_permission(app.ROLE_JUNIOR, "delete_history")
        assert not app.has_permission(None, "view_dashboard")

    def test_junior_cannot_delete_even_by_calling_function(self):
        rid = app.save_investigation(TestDatabase()._rec(), "a", "s")
        with pytest.raises(PermissionError):
            app.delete_all_history(app.ROLE_JUNIOR)
        with pytest.raises(PermissionError):
            app.delete_investigation(rid, app.ROLE_JUNIOR)
        with pytest.raises(PermissionError):
            app.delete_investigation(rid, None)
        assert app.count_investigations() == 1
        assert app.delete_investigation(rid, app.ROLE_ADMIN) == 1

    def test_junior_cannot_build_pdf(self):
        with pytest.raises(PermissionError):
            app.generate_report_pdf_bytes("# x", role=app.ROLE_JUNIOR)
        pdf = app.generate_report_pdf_bytes("# Title\n\n- item", role=app.ROLE_ADMIN)
        assert pdf.startswith(b"%PDF")


# ============================================== FEATURE 3: THREAT INTEL
def _resp(status=200, payload=None):
    r = mock.Mock()
    r.status_code = status
    r.json.return_value = payload or {}
    r.raise_for_status.side_effect = None if status < 400 else Exception("http error")
    return r


class TestThreatIntel:
    def test_abuseipdb_parsing(self):
        payload = {"data": {"abuseConfidenceScore": 100, "totalReports": 321, "countryCode": "RU",
                            "isp": "Evil ISP", "usageType": "Data Center", "domain": "evil.example",
                            "numDistinctUsers": 77, "lastReportedAt": "2026-10-20T10:00:00+00:00"}}
        with mock.patch.object(app.requests, "get", return_value=_resp(200, payload)) as g:
            e = app.check_abuseipdb("185.73.21.44", "KEY")
        assert g.call_args.kwargs["headers"]["Key"] == "KEY"
        assert g.call_args.kwargs["params"]["ipAddress"] == "185.73.21.44"
        assert e["status"] == "ok" and e["abuse_confidence_score"] == 100
        assert e["total_reports"] == 321 and e["country"] == "RU"
        assert app.ti_risk_level(e) == "high"
        assert "AbuseIPDB 100%" in app.ti_summary_text([e])

    def test_virustotal_parsing(self):
        payload = {"data": {"attributes": {"last_analysis_stats": {
            "malicious": 7, "suspicious": 1, "harmless": 60, "undetected": 20},
            "reputation": -40, "country": "NL", "as_owner": "Some AS"}}}
        with mock.patch.object(app.requests, "get", return_value=_resp(200, payload)) as g:
            e = app.check_virustotal("185.73.21.44", "VTKEY")
        assert g.call_args.kwargs["headers"]["x-apikey"] == "VTKEY"
        assert e["vt_malicious"] == 7 and e["abuse_confidence_score"] is None
        assert app.ti_risk_level(e) == "high"

    @pytest.mark.parametrize("status,needle", [(429, "Rate limit"), (401, "rejected")])
    def test_http_errors_are_handled(self, status, needle):
        with mock.patch.object(app.requests, "get", return_value=_resp(status)):
            e = app.check_abuseipdb("8.8.8.8", "KEY")
        assert e["status"] == "error" and needle in e["note"]

    def test_network_failure_is_handled(self):
        with mock.patch.object(app.requests, "get",
                               side_effect=app.requests.ConnectionError("down")):
            assert app.check_virustotal("8.8.8.8", "K")["status"] == "error"

    def test_pick_attacker_ips_skips_private_and_prefers_ai_mentions(self):
        log = "from 10.0.0.5 to 192.168.1.25 via 185.73.21.44 and 45.9.9.9"
        result = {"reason": "attacker 45.9.9.9 scanned"}
        ips = app.pick_attacker_ips(log, result)
        assert ips == ["45.9.9.9", "185.73.21.44"]          # private ones skipped, AI-mentioned first

    def test_enrich_without_key_and_caching(self, monkeypatch):
        e = app.enrich_ips(["8.8.8.8"], "AbuseIPDB", {})[0]
        assert e["status"] == "no_key"
        monkeypatch.setenv("ABUSEIPDB_API_KEY", "K")
        cache = {}
        payload = {"data": {"abuseConfidenceScore": 10}}
        with mock.patch.object(app.requests, "get", return_value=_resp(200, payload)) as g:
            app.enrich_ips(["8.8.8.8"], "AbuseIPDB", cache)
            app.enrich_ips(["8.8.8.8"], "AbuseIPDB", cache)
        assert g.call_count == 1                              # second lookup came from cache

    def test_pipeline_attaches_threat_intel_only_for_attacks(self, monkeypatch):
        monkeypatch.setenv("ABUSEIPDB_API_KEY", "K")
        payload = {"data": {"abuseConfidenceScore": 88, "totalReports": 5, "countryCode": "US"}}
        with mock.patch.object(app.genai, "Client", FakeGemini()), \
                mock.patch.object(app.requests, "get", return_value=_resp(200, payload)):
            rec = app.process_log("LOGIN FAILED - User: admin - IP: 185.73.21.44",
                                  base_cfg(ti_on=True), app.DataMasker(), "single", "t", ti_cache={})
        assert rec["abuse_score"] == 88 and rec["threat_intel"][0]["ip"] == "185.73.21.44"
        saved = app.query_investigations()[0]
        assert saved["abuse_score"] == 88                    # persisted with the record

        normal = FakeGemini(attack_payload(classification="Normal", severity="Low"))
        with mock.patch.object(app.genai, "Client", normal), \
                mock.patch.object(app.requests, "get") as g:
            rec2 = app.process_log("LOGIN SUCCESS - User: sara - IP: 185.73.21.44",
                                   base_cfg(ti_on=True), app.DataMasker(), "single", "t", ti_cache={})
        assert rec2["threat_intel"] == [] and g.call_count == 0


# ==================================================== FEATURE 2: ALERTS
class TestAlerts:
    def _rec(self, severity="High"):
        return {"classification": "Malicious", "attack_type": "Brute Force", "severity": severity,
                "confidence": 90, "mitre_technique_id": "T1110", "mitre_technique_name": "BF",
                "log_line": "LOGIN FAILED - User: admin - IP: 185.73.21.44", "reason": "r",
                "recommended_action": "a", "threat_intel": []}

    def test_channels_come_only_from_env(self, monkeypatch):
        assert not any(app.configured_alert_channels().values())
        monkeypatch.setenv("DISCORD_WEBHOOK_URL", "https://discord.com/api/webhooks/1/x")
        monkeypatch.setenv("SMTP_HOST", "smtp.example.com")
        monkeypatch.setenv("SMTP_USER", "me@example.com")
        monkeypatch.setenv("ALERT_EMAIL_TO", "soc@example.com")
        ch = app.configured_alert_channels()
        assert ch["Discord"] and ch["Email"] and not ch["Slack"]

    def test_severity_rule(self):
        assert app.is_alert_severity("High") and app.is_alert_severity("critical")
        assert not any(app.is_alert_severity(s) for s in ("Low", "Medium", "N/A", "Error"))

    def test_discord_and_slack_payloads(self, monkeypatch):
        monkeypatch.setenv("DISCORD_WEBHOOK_URL", "https://discord.com/api/webhooks/1/x")
        monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/T/B/x")
        fields = app.build_alert_fields(self._rec("Critical"), "admin")
        with mock.patch.object(app.requests, "post", return_value=_resp(204)) as post:
            res = app.dispatch_alert(fields, ["Discord", "Slack"])
        assert res == {"Discord": "sent", "Slack": "sent"}
        urls = [c.args[0] for c in post.call_args_list]
        assert urls[0].startswith("https://discord.com") and urls[1].startswith("https://hooks.slack.com")
        assert "CRITICAL" in post.call_args_list[0].kwargs["json"]["embeds"][0]["title"]

    def test_email_via_smtplib(self, monkeypatch):
        for k, v in {"SMTP_HOST": "smtp.example.com", "SMTP_PORT": "587", "SMTP_USER": "me@x.com",
                     "SMTP_PASSWORD": "pw", "ALERT_EMAIL_TO": "a@x.com, b@x.com"}.items():
            monkeypatch.setenv(k, v)
        with mock.patch.object(app.smtplib, "SMTP") as smtp:
            res = app.dispatch_alert(app.build_alert_fields(self._rec(), "admin"), ["Email"])
        assert res == {"Email": "sent"}
        server = smtp.return_value.__enter__.return_value
        server.starttls.assert_called_once()
        server.login.assert_called_once_with("me@x.com", "pw")
        msg = server.send_message.call_args.args[0]
        assert msg["To"] == "a@x.com, b@x.com" and "ALERT" in msg["Subject"]

    def test_failure_does_not_raise(self, monkeypatch):
        monkeypatch.setenv("DISCORD_WEBHOOK_URL", "https://discord.com/api/webhooks/1/x")
        with mock.patch.object(app.requests, "post", side_effect=app.requests.ConnectionError("x")):
            res = app.dispatch_alert(app.build_alert_fields(self._rec(), "a"), ["Discord"])
        assert res["Discord"].startswith("failed")

    def test_rejects_non_https_webhook(self, monkeypatch):
        monkeypatch.setenv("DISCORD_WEBHOOK_URL", "http://insecure.example/hook")
        res = app.dispatch_alert(app.build_alert_fields(self._rec(), "a"), ["Discord"])
        assert res["Discord"].startswith("failed")

    def test_toggle_threshold_and_cap(self, monkeypatch):
        monkeypatch.setattr(app.time, "sleep", lambda s: None)
        cfg = base_cfg(alerts_on=True, alert_channels=["Discord"])
        m = app.DataMasker()
        with mock.patch.object(app, "dispatch_alert", return_value={"Discord": "sent"}) as d:
            assert app.maybe_send_alert(self._rec("Low"), cfg, m, "a") == "not triggered"
            assert app.maybe_send_alert(self._rec("Medium"), cfg, m, "a") == "not triggered"
            assert app.maybe_send_alert(self._rec("High"), cfg, m, "a").startswith("sent")
            assert app.maybe_send_alert(self._rec("Critical"), cfg, m, "a").startswith("sent")
            assert d.call_count == 2
            off = base_cfg(alerts_on=False, alert_channels=["Discord"])
            assert app.maybe_send_alert(self._rec("Critical"), off, m, "a") == "alerts disabled"
            assert d.call_count == 2                          # toggle OFF -> nothing sent
            budget = {"left": 1, "suppressed": 0}
            app.maybe_send_alert(self._rec("High"), cfg, m, "a", budget)
            assert "suppressed" in app.maybe_send_alert(self._rec("High"), cfg, m, "a", budget)
            assert budget["suppressed"] == 1

    def test_mask_alerts_option(self, monkeypatch):
        monkeypatch.setattr(app.time, "sleep", lambda s: None)
        cfg = base_cfg(alerts_on=True, alert_channels=["Slack"], mask_alerts=True)
        m = app.DataMasker()
        m.mask("User: admin")
        with mock.patch.object(app, "dispatch_alert", return_value={"Slack": "sent"}) as d:
            app.maybe_send_alert(self._rec(), cfg, m, "a")
        sent = d.call_args.args[0]
        assert "admin" not in sent["log"] and "185.73.21.44" not in sent["log"]

    def test_pipeline_triggers_alert(self, monkeypatch):
        monkeypatch.setattr(app.time, "sleep", lambda s: None)
        cfg = base_cfg(alerts_on=True, alert_channels=["Discord"])
        with mock.patch.object(app.genai, "Client", FakeGemini()), \
                mock.patch.object(app, "dispatch_alert", return_value={"Discord": "sent"}) as d:
            rec = app.process_log("LOGIN FAILED - User: admin - IP: 185.73.21.44", cfg,
                                  app.DataMasker(), "single", "t")
        assert d.call_count == 1 and rec["alert_status"].startswith("sent")
        assert "admin" in d.call_args.args[0]["log"]          # analyst gets the real values


# ============================================ BATCH + REPORT + CSV PARSER
class TestBatchAndReports:
    LOGS = ["LOGIN FAILED - User: admin - IP: 185.73.21.44",
            "LOGIN SUCCESS - User: sara - IP: 185.73.21.44"]

    def test_batch_usage_cost_and_shared_masker(self):
        fake = FakeGemini(prompt_tokens=100, out_tokens=40)
        with mock.patch.object(app.genai, "Client", fake):
            recs, masker, _ = app.run_batch_analysis(self.LOGS, ["Brute Force", "Normal"],
                                                     base_cfg(), "t.csv", "tester", {})
        assert len(recs) == 2 and all(r["inv_id"] for r in recs)
        assert sum(r["input_tokens"] for r in recs) == 200
        assert sum(r["cost_usd"] for r in recs) == pytest.approx(
            2 * app.estimate_cost("gemini-2.5-flash", 100, 40))
        assert "IP_01" in fake.prompts[1]                       # same IP -> same placeholder
        assert app.count_investigations() == 2

    def test_report_contains_new_sections_and_metrics(self):
        with mock.patch.object(app.genai, "Client", FakeGemini()):
            recs, _, _ = app.run_batch_analysis(self.LOGS, ["Brute Force", "Normal"],
                                                base_cfg(), "t.csv", "tester", {})
        df = app.records_to_df(recs)
        md = app.generate_report_markdown(df, app.compute_metrics(df), "t.csv",
                                          model="gemini-2.5-flash",
                                          fp_ids={recs[0]["inv_id"]}, total_corrections=1)
        for needle in ("Executive Summary", "Threat Intelligence Summary", "API Usage",
                       "Total tokens", "FALSE POSITIVE", "Total analyst corrections"):
            assert needle in md
        assert "admin" in md                                    # real values, not placeholders

    def test_report_html_is_xss_safe(self):
        evil = "<script>alert(1)</script><img src=x onerror=alert(2)>"
        df = pd.DataFrame([{"log_line": evil, "classification": "Malicious", "attack_type": evil,
                            "severity": "High", "confidence": 90, "mitre_tactic": evil,
                            "mitre_technique_id": "T1", "mitre_technique_name": evil,
                            "reason": evil, "recommended_action": evil, "indicators": [evil],
                            "investigation_steps": [evil], "true_label": "", "threat_intel": []}])
        md = app.generate_report_markdown(df, app.compute_metrics(df))
        out = app.markdown_to_html(md)
        assert "<script>" not in out and "<img" not in out
        assert "Content-Security-Policy" in out and "default-src 'none'" in out
        # PDF generation must also cope with the hostile text
        assert app.generate_report_pdf_bytes(md, role=app.ROLE_ADMIN).startswith(b"%PDF")

    def test_csv_parser_unchanged_behaviour(self):
        raw = 'log,true_label\n"LOGIN FAILED, admin",Brute Force\n"LOGIN OK - Sara",Normal\n'
        logs, labels, info = app.parse_labeled_csv(raw)
        assert logs == ["LOGIN FAILED, admin", "LOGIN OK - Sara"]
        assert labels == ["Brute Force", "Normal"] and info["status"] == "ok"

    def test_metrics_unchanged_behaviour(self):
        df = pd.DataFrame({"true_label": ["Brute Force", "Normal", "Normal", "SQLi"],
                           "classification": ["Malicious", "Normal", "Malicious", "Normal"]})
        m = app.compute_metrics(df)
        assert (m["TP"], m["TN"], m["FP"], m["FN"]) == (1, 1, 1, 1)

    def test_sample_files_parse(self):
        raw = (ROOT / "sample_logs" / "sample_labeled_logs.csv").read_text(encoding="utf-8")
        logs, labels, info = app.parse_labeled_csv(raw)
        assert info["status"] == "ok" and len(logs) == len(labels) >= 10


# ====================================== PRICING / COST FIX (gemini-3.8-flash)
class TestCostFix:
    def test_gemini_38_flash_is_priced(self):
        from datetime import date
        assert app.get_pricing("gemini-3.8-flash", date(2026, 10, 25)) == (0.75, 3.75, True)
        # announced price change on 1 Jan 2027
        assert app.get_pricing("gemini-3.8-flash", date(2026, 12, 31)) == (0.75, 3.75, True)
        assert app.get_pricing("gemini-3.8-flash", date(2027, 1, 1)) == (1.50, 7.50, True)
        assert "gemini-3.8-flash" in app.MODEL_PRICING

    def test_cost_math_for_38_flash(self):
        from datetime import date
        with mock.patch.object(app, "date") as d:
            d.today.return_value = date(2026, 10, 25)
            d.side_effect = lambda *a, **k: date(*a, **k)
            cost = app.estimate_cost("gemini-3.8-flash", 410, 440)
        assert cost == pytest.approx(410 / 1e6 * 0.75 + 440 / 1e6 * 3.75)

    def test_price_change_note(self):
        from datetime import date
        note = app.pricing_note("gemini-3.8-flash", date(2026, 10, 25))
        assert "31 Dec 2026" in note and "$1.5" in note
        assert app.pricing_note("gemini-3.8-flash", date(2027, 2, 1)) == ""
        assert app.pricing_note("gemini-2.5-flash") == ""

    def test_unknown_model_shows_na_not_zero(self):
        assert app.cost_label("mystery-model", 0.0, tokens=500) == "n/a"
        assert app.cost_label("mystery-model", 0.0, tokens=0) == "$0.000000"
        assert app.cost_label("gemini-3.8-flash", 0.001958, tokens=850) == "$0.001958"

    def test_total_token_count_is_a_safety_net(self):
        usage = SimpleNamespace(prompt_token_count=100, candidates_token_count=20,
                                thoughts_token_count=None, total_token_count=500)
        u = app._usage_from_response(SimpleNamespace(usage_metadata=usage), "gemini-2.5-flash")
        assert u["input_tokens"] == 100 and u["output_tokens"] == 400   # hidden thinking billed
        usage2 = SimpleNamespace(prompt_token_count=100, candidates_token_count=20,
                                 thoughts_token_count=30, total_token_count=150)
        u2 = app._usage_from_response(SimpleNamespace(usage_metadata=usage2), "gemini-2.5-flash")
        assert u2["output_tokens"] == 50

    def test_old_zero_cost_rows_are_repriced_in_totals(self):
        rec = TestDatabase()._rec(input_tokens=1000, output_tokens=1000, cost_usd=0.0,
                                  model="gemini-3.8-flash")
        app.save_investigation(rec, "a", "s")
        unknown = TestDatabase()._rec(input_tokens=1000, output_tokens=1000, cost_usd=0.0,
                                      model="mystery-model")
        app.save_investigation(unknown, "a", "s")
        priced = TestDatabase()._rec(input_tokens=1000, output_tokens=0, cost_usd=0.5, model="x")
        app.save_investigation(priced, "a", "s")
        total = app.db_usage_totals()["cost"]
        expected = app.estimate_cost("gemini-3.8-flash", 1000, 1000) + 0.5
        assert total == pytest.approx(expected)       # unknown model stays unpriced, stored cost kept


class TestDesignAndBranding:
    def test_no_semester_branding_anywhere(self):
        src = APP_FILE.read_text(encoding="utf-8")
        assert "7th" not in src and "Semester" not in src
        md = app.generate_report_markdown(pd.DataFrame([{"classification": "Normal"}]), {"total": 0})
        assert "7th" not in md and "Semester" not in md
        assert "7th" not in app.markdown_to_html(md)

    def test_md_money_escapes_dollars(self):
        assert app.md_money("$1.5/1M in, $7.5/1M out") == "\\$1.5/1M in, \\$7.5/1M out"

    def test_streamlit_theme_file_ships(self):
        cfg = (ROOT / ".streamlit" / "config.toml").read_text(encoding="utf-8")
        assert 'base = "light"' in cfg

    def test_screen_table_is_readable(self):
        recs = [{"inv_id": 3, "log_line": "x", "classification": "Malicious", "severity": "High",
                 "confidence": 95, "abuse_score": 97, "threat_intel": [], "indicators": [],
                 "investigation_steps": [], "alert_status": "n/a", "input_tokens": 5,
                 "output_tokens": 6, "cost_usd": 0.001, "attack_type": "BF", "true_label": "",
                 "masked_log": "m", "reason": "r"}]
        d = app.screen_df(pd.DataFrame(recs), extra=("reason",))
        assert d["classification"].iloc[0].startswith("🔴") and d["severity"].iloc[0].startswith("🟧")
        assert "masked_log" not in d.columns and "reason" in d.columns
        cfgc = app.table_config(d)
        assert "confidence" in cfgc and "cost_usd" in cfgc and "masked_log" not in cfgc


# ========================================== END-TO-END STREAMLIT UI TESTS
@pytest.fixture
def gemini_ui(monkeypatch):
    """Patch the real SDK client so the Streamlit script talks to our fake."""
    fake = FakeGemini()
    with mock.patch("google.genai.Client", fake):
        yield fake


def _new_app():
    from streamlit.testing.v1 import AppTest
    return AppTest.from_file(str(APP_FILE), default_timeout=60)


def _login(at, user, password):
    at.run()
    at.text_input(key="login_user").input(user)
    at.text_input(key="login_pass").input(password)
    [b for b in at.button if "Sign in" in b.label][0].click()
    at.run()
    return at


def _goto(at, page):
    """Click the sidebar navigation button for a page."""
    at.button(key=f"nav_{page}").click()
    at.run()
    assert not at.exception, at.exception
    return at


def _nav_buttons(at):
    return [b for b in at.button if (b.key or "").startswith("nav_")]


def _all_text(at) -> str:
    parts = []
    for coll in (at.markdown, at.caption, at.error, at.warning, at.success, at.info, at.metric):
        for el in coll:
            parts.append(str(getattr(el, "value", "")))
            parts.append(str(getattr(el, "label", "")))
    return "\n".join(parts)


class TestStreamlitUI:
    def test_login_page_design_and_auth_required(self, gemini_ui):
        at = _new_app().run()
        assert not at.exception
        html = " ".join(m.value for m in at.markdown)
        assert "Investigate threats faster" in html and "Welcome back" in html
        assert "7th" not in html
        assert at.text_input(key="login_user") is not None
        assert not _nav_buttons(at)                           # nothing visible before login
        at.text_input(key="login_user").input("admin")
        at.text_input(key="login_pass").input("nope")
        [b for b in at.button if "Sign in" in b.label][0].click()
        at.run()
        assert any("Invalid username or password" in e.value for e in at.error)
        assert not _nav_buttons(at)

    def test_lockout_after_five_failures(self, gemini_ui):
        at = _new_app().run()
        for _ in range(5):
            at.text_input(key="login_user").input("admin")
            at.text_input(key="login_pass").input("bad")
            [b for b in at.button if "Sign in" in b.label][0].click()
            at.run()
        assert any("Locked for 60 seconds" in e.value or "Too many failed" in e.value
                   for e in at.error)

    def test_sidebar_navigation_and_dashboard(self, gemini_ui):
        at = _login(_new_app(), "admin", "Admin@12345")
        assert not at.exception, at.exception
        assert [b.key for b in _nav_buttons(at)] == [
            "nav_dashboard", "nav_single", "nav_batch", "nav_report", "nav_history"]
        text = _all_text(at)
        for needle in ("Total Investigations", "Total Analyst Corrections", "Tokens (this session)",
                       "Est. Cost (this session)", "Est. Cost (all time)", "System status",
                       "API usage &amp; cost", "gemini-3.8-flash"):
            assert needle in text, needle
        for page, title in (("single", "Single Log Analysis"), ("batch", "Batch Analysis"),
                            ("report", "Evaluation & Report"), ("history", "History")):
            _goto(at, page)
            assert any(app.esc(title) in m.value and "ph-title" in m.value for m in at.markdown), page
            assert "Total Analyst Corrections" in _all_text(at)     # KPI strip on every page
        assert "7th" not in _all_text(at)

    def test_model_defaults_to_gemini_38_flash(self, gemini_ui):
        at = _login(_new_app(), "admin", "Admin@12345")
        sel = at.selectbox(key="model_select")
        assert "gemini-3.8-flash" in sel.options
        if not os.getenv("GEMINI_MODEL"):
            assert sel.value == "gemini-3.8-flash"
        captions = " ".join(c.value for c in at.caption)
        assert "\\$0.75/1M input" in captions or "0.75" in captions

    def test_admin_full_flow(self, gemini_ui):
        at = _login(_new_app(), "admin", "Admin@12345")
        assert not at.exception, at.exception
        _goto(at, "single")
        at.button(key="analyze_single").click()
        at.run()
        assert not at.exception, at.exception
        # Gemini received masked text only; UI shows the restored values
        prompt = gemini_ui.prompts[0]
        assert "185.73.21.44" not in prompt and "USER_01" in prompt
        body = _all_text(at)
        assert "185.73.21.44" in body and "IP_01" not in body.split("Privacy check")[0]
        assert any(m.label == "Classification" and m.value == "Malicious" for m in at.metric)
        # Feature 6 - tokens / cost shown
        assert any("Tokens:" in c.value and "Est. cost" in c.value for c in at.caption)
        assert any("Tokens (this session)" in m.value for m in at.markdown)
        # Feature 4 - saved
        assert app.count_investigations() == 1
        # Feature 5 - mark false positive, dashboard metric increases
        assert app.count_corrections() == 0
        [b for b in at.button if b.label.startswith("🚩")][0].click()
        at.run()
        assert not at.exception, at.exception
        assert app.count_corrections() == 1
        assert any(">1<" in m.value and "Total Analyst Corrections" in m.value for m in at.markdown)
        # Admin sees the danger zone on the History page
        _goto(at, "history")
        assert "Danger zone" in " ".join(e.label for e in at.expander)
        assert "restricted to the Admin role" not in _all_text(at)

    def test_junior_restrictions_in_ui(self, gemini_ui):
        at = _login(_new_app(), "analyst", "Analyst@12345")
        assert not at.exception, at.exception
        assert len(_nav_buttons(at)) == 5                     # can view dashboard & history
        assert any("Junior Analyst" in m.value and "role-badge" in m.value for m in at.markdown)
        _goto(at, "single")
        at.button(key="analyze_single").click()               # can analyze
        at.run()
        assert not at.exception, at.exception
        assert app.count_investigations() == 1
        [b for b in at.button if b.label.startswith("🚩")][0].click()   # may give feedback
        at.run()
        assert app.count_corrections() == 1
        _goto(at, "history")
        assert "Danger zone" not in " ".join(e.label for e in at.expander)
        assert any("restricted to the Admin role" in i.value for i in at.info)

    def test_junior_pdf_is_blocked_in_report_page(self, gemini_ui):
        at = _login(_new_app(), "analyst", "Analyst@12345")
        recs, _, _ = app.run_batch_analysis(
            ["LOGIN FAILED - User: admin - IP: 185.73.21.44"], ["Brute Force"], base_cfg(),
            "x.csv", "analyst", {})
        at.session_state["batch_df"] = app.records_to_df(recs)
        at.session_state["batch_filename"] = "x.csv"
        _goto(at, "report")
        assert any("PDF reports are restricted" in w.value for w in at.warning)

    def test_admin_can_see_pdf_button_in_report_page(self, gemini_ui):
        at = _login(_new_app(), "admin", "Admin@12345")
        recs, _, _ = app.run_batch_analysis(
            ["LOGIN FAILED - User: admin - IP: 185.73.21.44"], ["Brute Force"], base_cfg(),
            "x.csv", "admin", {})
        at.session_state["batch_df"] = app.records_to_df(recs)
        at.session_state["batch_filename"] = "x.csv"
        _goto(at, "report")
        assert not any("PDF reports are restricted" in w.value for w in at.warning)

    def test_batch_results_with_fp_buttons_survive_rerun(self, gemini_ui):
        at = _login(_new_app(), "admin", "Admin@12345")
        recs, masker, _ = app.run_batch_analysis(
            TestBatchAndReports.LOGS, ["Brute Force", "Normal"], base_cfg(), "x.csv", "admin", {})
        at.session_state["batch_df"] = app.records_to_df(recs)
        at.session_state["batch_filename"] = "x.csv"
        at.session_state["batch"] = {"records": recs, "mapping": masker.table(),
                                     "filename": "x.csv", "suppressed": 0}
        _goto(at, "batch")
        fp_buttons = [b for b in at.button if b.label.startswith("🚩")]
        assert len(fp_buttons) >= 2                           # one beside each analyzed log
        fp_buttons[0].click()
        at.run()
        assert not at.exception, at.exception
        assert app.count_corrections() == 1

    def test_history_persists_across_app_restart(self, gemini_ui):
        at = _login(_new_app(), "admin", "Admin@12345")
        _goto(at, "single")
        at.button(key="analyze_single").click()
        at.run()
        assert app.count_investigations() == 1
        at2 = _login(_new_app(), "admin", "Admin@12345")      # brand-new session == restart
        assert not at2.exception, at2.exception
        assert any("Total Investigations" in m.value and ">1<" in m.value for m in at2.markdown)
        _goto(at2, "history")
        assert any("Brute Force" in m.value for m in at2.markdown)

    def test_unknown_model_cost_displays_na_not_zero(self, gemini_ui, monkeypatch):
        monkeypatch.setenv("GEMINI_MODEL", "mystery-model")
        at = _login(_new_app(), "admin", "Admin@12345")
        _goto(at, "single")
        at.button(key="analyze_single").click()
        at.run()
        assert not at.exception, at.exception
        assert any("Est. cost: n/a" in c.value for c in at.caption)
        assert any("Est. Cost (this session)" in m.value and "n/a" in m.value for m in at.markdown)

    def test_known_model_cost_is_displayed(self, gemini_ui):
        at = _login(_new_app(), "admin", "Admin@12345")
        _goto(at, "single")
        at.button(key="analyze_single").click()
        at.run()
        # FakeGemini: 120 in / 60 out tokens
        expected = app.fmt_cost(app.estimate_cost(at.selectbox(key="model_select").value, 120, 60))
        assert any(f"Est. cost: {expected}" in c.value.replace("\\$", "$") for c in at.caption)

    def test_hostile_username_is_escaped_in_sidebar(self, gemini_ui):
        app.create_user("<img src=x onerror=alert(1)>", "Pw@12345678", app.ROLE_JUNIOR)
        at = _login(_new_app(), "<img src=x onerror=alert(1)>", "Pw@12345678")
        assert not at.exception, at.exception
        side = " ".join(m.value for m in at.sidebar.markdown)
        assert "<img src=x" not in side and "&lt;img" in side

    def test_missing_gemini_key_disables_analysis_but_history_still_works(self, monkeypatch):
        monkeypatch.delenv("GEMINI_API_KEY", raising=False)
        monkeypatch.setattr(app, "load_dotenv", None, raising=False)
        at = _login(_new_app(), "admin", "Admin@12345")
        assert not at.exception, at.exception
        _goto(at, "single")
        assert at.button(key="analyze_single").disabled
        assert any("GEMINI_API_KEY not found" in e.value for e in at.error)
        _goto(at, "history")
        assert len(_nav_buttons(at)) == 5
