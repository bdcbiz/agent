"""Native SDK recording transport: synthetic data only, no network."""

import importlib.util
import unittest
from pathlib import Path

import sentry_sdk
from sentry_sdk.transport import Transport

SPEC = importlib.util.spec_from_file_location(
    "credential_telemetry_subject", Path(__file__).resolve().parents[1] / "credential_telemetry.py"
)
SUBJECT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SUBJECT)
SENTINEL = "SYNTHETIC_CREDENTIAL_MUST_NEVER_REACH_TELEMETRY"


class RecordingTransport(Transport):
    def __init__(self, options):
        super().__init__(options)
        self.envelopes = []

    def capture_envelope(self, envelope):
        self.envelopes.append(envelope.serialize())


class TestCredentialTelemetry(unittest.TestCase):
    def setUp(self):
        self.client = sentry_sdk.Client(
            dsn="https://synthetic@example.invalid/1",
            default_integrations=False,
            transport=RecordingTransport,
            before_send=SUBJECT.credential_before_send,
            before_send_transaction=SUBJECT.credential_before_send,
            include_local_variables=True,
            traces_sample_rate=1.0,
        )

    def tearDown(self):
        self.client.close()

    def emit(self, event):
        self.client.capture_event(event)
        self.client.flush()

    def test_protected_http_bodies_are_dropped_before_transport(self):
        for path in (
            "/server/push-images",
            "/server/pull-images",
            "/benches/synthetic/update_inplace",
            "/benches",
            "/benches/synthetic/sites",
            "/benches/synthetic/sites/restore",
            "/benches/synthetic/sites/synthetic.invalid/restore",
            "/benches/synthetic/sites/synthetic.invalid/backup",
        ):
            self.emit(
                {"message": "synthetic", "request": {"url": "http://localhost" + path, "data": SENTINEL}}
            )
        self.assertEqual(self.client.transport.envelopes, [])

    def test_protected_native_frames_drop_locals(self):
        cases = [
            ("agent.web", "update_inplace"),
            ("agent.server", "docker_login"),
            ("agent.bench", "_update_inplace_job"),
            ("agent.git_auth", "prepare_apps"),
            ("agent.registry_credentials", "store_auth"),
            ("agent.web", "new_bench"),
            ("agent.server", "new_bench"),
            ("agent.server", "_new_bench_job"),
            ("agent.server", "bench_init"),
            ("agent.bench", "new_site"),
            ("agent.bench", "_new_site_job"),
            ("agent.bench", "_new_site_from_backup_job"),
            ("agent.bench", "_restore_site_job"),
            ("agent.bench", "_backup_site_job"),
            ("agent.site", "restore_site"),
            ("agent.site", "backup_site"),
        ]
        for module, function in cases:
            self.emit(
                {
                    "exception": {
                        "values": [
                            {
                                "type": "RuntimeError",
                                "value": "safe",
                                "stacktrace": {
                                    "frames": [
                                        {
                                            "module": module,
                                            "function": function,
                                            "vars": {"password": SENTINEL},
                                        }
                                    ]
                                },
                            }
                        ]
                    }
                }
            )
        self.assertEqual(self.client.transport.envelopes, [])

    def test_tls_http_certificate_body_and_tags_are_dropped(self):
        self.emit(
            {
                "message": "synthetic TLS failure",
                "request": {
                    "url": "https://synthetic-agent.invalid/proxy/hosts",
                    "data": {"certificate": {"privkey.pem": SENTINEL}},
                },
                "tags": {"synthetic": SENTINEL},
            }
        )
        self.assertEqual(self.client.transport.envelopes, [])

    def test_tls_actual_failure_traceback_certificate_locals_are_dropped(self):
        for module, function in (
            ("agent.web", "proxy_add_host"),
            ("agent.proxy", "add_host_job"),
            ("agent.proxy", "add_host"),
        ):
            namespace = {"__name__": module}
            exec(
                compile(
                    f"def {function}(certificate):\n raise OSError('synthetic TLS write failure')\n",
                    "synthetic/" + module.replace(".", "/") + ".py",
                    "exec",
                ),
                namespace,
            )
            try:
                namespace[function]({"privkey.pem": SENTINEL})
            except OSError as error:
                with sentry_sdk.isolation_scope() as scope:
                    scope.set_client(self.client)
                    sentry_sdk.capture_exception(error)
        self.client.flush()
        self.assertEqual(self.client.transport.envelopes, [])

    def test_tls_native_sdk_worker_transactions_with_certificate_data_are_dropped(self):
        with sentry_sdk.isolation_scope() as scope:
            scope.set_client(self.client)
            for name in (
                "proxy_add_host",
                "agent.web.proxy_add_host",
                "add_host_job",
                "add_host",
                "agent.proxy.Proxy.add_host_job",
                "agent.proxy.Proxy.add_host",
            ):
                with sentry_sdk.start_transaction(name=name) as transaction:
                    transaction.set_data("certificate", {"privkey.pem": SENTINEL})
                    transaction.set_tag("synthetic", SENTINEL)
        self.client.flush()
        self.assertEqual(self.client.transport.envelopes, [])

    def test_unrelated_proxy_routes_functions_and_transactions_are_preserved(self):
        self.emit({"message": "safe", "request": {"url": "http://localhost/proxy/hosts/redirects"}})
        event = {
            "exception": {
                "values": [
                    {"stacktrace": {"frames": [{"module": "agent.unrelated", "function": "add_host"}]}}
                ]
            }
        }
        self.emit(event)
        with sentry_sdk.isolation_scope() as scope:
            scope.set_client(self.client)
            with sentry_sdk.start_transaction(name="agent.proxy.Proxy.add_host_job_unrelated"):
                pass
        self.client.flush()
        self.assertEqual(len(self.client.transport.envelopes), 3)

    def test_sdk_actual_traceback_locals_are_dropped(self):
        namespace = {"__name__": "agent.git_auth"}
        exec(
            compile(
                "def prepare_apps():\n credential = "
                + repr(SENTINEL)
                + "\n raise RuntimeError('safe synthetic failure')\n",
                "synthetic/agent/git_auth.py",
                "exec",
            ),
            namespace,
        )
        try:
            namespace["prepare_apps"]()
        except RuntimeError as error:
            with sentry_sdk.isolation_scope() as scope:
                scope.set_client(self.client)
                sentry_sdk.capture_exception(error)
        self.client.flush()
        self.assertEqual(self.client.transport.envelopes, [])

    def test_unrelated_telemetry_is_preserved(self):
        self.emit({"message": "unrelated synthetic event", "request": {"url": "http://localhost/health"}})
        self.assertEqual(len(self.client.transport.envelopes), 1)
        self.assertNotIn(SENTINEL.encode(), b"".join(self.client.transport.envelopes))

    def test_required_site_and_recovery_routes_are_explicitly_protected(self):
        for path in (
            "/benches/synthetic/sites",
            "/benches/synthetic/sites/restore",
            "/benches/synthetic/sites/synthetic.invalid/restore",
            "/benches/synthetic/sites/synthetic.invalid/backup",
            "/benches/synthetic/recover_update_inplace",
        ):
            self.emit({"request": {"url": "http://localhost" + path, "data": SENTINEL}})
        for function in (
            "_new_site_job",
            "_new_site_from_backup_job",
            "_restore_site_job",
            "_backup_site_job",
            "recover_update_inplace",
        ):
            self.emit({"transaction": "agent.bench.Bench." + function, "extra": {"secret": SENTINEL}})
        self.assertEqual(self.client.transport.envelopes, [])

    def test_same_function_name_in_unrelated_module_is_not_suppressed(self):
        event = {
            "exception": {
                "values": [
                    {"stacktrace": {"frames": [{"module": "agent.unrelated", "function": "docker_login"}]}}
                ]
            }
        }
        self.assertIs(SUBJECT.credential_before_send(event, {}), event)

    def test_native_sdk_transactions_do_not_export_job_credentials(self):
        with sentry_sdk.isolation_scope() as scope:
            scope.set_client(self.client)
            for name in (
                "agent.server.Server._pull_docker_images_job",
                "agent.bench.Bench._update_inplace_job",
                "agent.server.Server._new_bench_job",
                "new_bench",
                "agent.bench.Bench._new_site_job",
                "agent.bench.Bench._new_site_from_backup_job",
                "agent.bench.Bench._restore_site_job",
                "agent.bench.Bench._backup_site_job",
            ):
                with sentry_sdk.start_transaction(name=name) as transaction:
                    transaction.set_data("synthetic", SENTINEL)
        self.client.flush()
        self.assertEqual(self.client.transport.envelopes, [])

    def test_unrelated_transaction_is_preserved(self):
        with sentry_sdk.isolation_scope() as scope:
            scope.set_client(self.client)
            with sentry_sdk.start_transaction(name="agent.unrelated.safe_operation"):
                pass
        self.client.flush()
        self.assertEqual(len(self.client.transport.envelopes), 1)

    def test_actual_sdk_bare_worker_transactions_drop_signed_query_spans(self):
        with sentry_sdk.isolation_scope() as scope:
            scope.set_client(self.client)
            for name in (
                "_new_bench_job",
                "_new_site_job",
                "_new_site_from_backup_job",
                "_restore_site_job",
                "_backup_site_job",
            ):
                with sentry_sdk.start_transaction(name=name) as transaction:  # noqa: SIM117
                    with transaction.start_child(
                        op="http.client", description="GET synthetic.invalid"
                    ) as span:
                        span.set_data("http.query", "signature=" + SENTINEL)
        self.client.flush()
        self.assertEqual(self.client.transport.envelopes, [])

    def test_similar_unselected_transaction_name_is_not_suppressed(self):
        with sentry_sdk.isolation_scope() as scope:
            scope.set_client(self.client)
            with sentry_sdk.start_transaction(name="_restore_site_job_unrelated"):
                pass
        self.client.flush()
        self.assertEqual(len(self.client.transport.envelopes), 1)


if __name__ == "__main__":
    unittest.main()
