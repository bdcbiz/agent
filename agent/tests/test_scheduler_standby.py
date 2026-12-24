from __future__ import annotations

import os
import unittest

from jinja2 import Environment, FileSystemLoader


ROOT = os.path.join(os.path.dirname(__file__), "..")
STANDBY_COMMAND = '/bin/sh -c "flock config/scheduler_process true && exec bench schedule"'


class TestSchedulerStandby(unittest.TestCase):
    def render_bench_supervisor(self, use_rq_workerpool):
        environment = Environment(loader=FileSystemLoader(os.path.join(ROOT, "templates")))
        return environment.get_template("bench/supervisor.conf").render(
            use_rq_workerpool=use_rq_workerpool,
            environment_variables=None,
            gunicorn_workers=1,
            http_timeout=30,
            name="test",
            statsd_host="127.0.0.1",
            gunicorn_threads_per_worker=0,
            host_server="test",
            background_workers=1,
            merge_all_rq_queues=False,
            merge_default_and_short_rq_queues=False,
            is_ssh_enabled=False,
            is_code_server_enabled=False,
            custom_workers={},
            custom_workers_group="",
        )

    def render_image_supervisor(self, use_rq_workerpool):
        environment = Environment(loader=FileSystemLoader(os.path.join(ROOT, "build_configs", "config")))
        return environment.get_template("supervisor.conf").render(
            doc={"use_rq_workerpool": use_rq_workerpool},
        )

    def test_worker_pool_uses_lock_waiting_standby_in_both_supervisor_templates(self):
        for rendered in (self.render_bench_supervisor(True), self.render_image_supervisor(True)):
            schedule_block = rendered.split("[program:frappe-bench-frappe-schedule]", 1)[1]
            self.assertIn(STANDBY_COMMAND, schedule_block.split("[program:", 1)[0])
            self.assertIn("autorestart=true", schedule_block.split("[program:", 1)[0])

    def test_non_worker_pool_keeps_direct_scheduler_command(self):
        for rendered in (self.render_bench_supervisor(False), self.render_image_supervisor(False)):
            schedule_block = rendered.split("[program:frappe-bench-frappe-schedule]", 1)[1]
            schedule_block = schedule_block.split("[program:", 1)[0]
            self.assertIn("command=bench schedule", schedule_block)
            self.assertNotIn("flock config/", schedule_block)


if __name__ == "__main__":
    unittest.main()
