"""Celery application setup.

Queues are split by latency profile (README §3.2.4) so a backlog of slow
sandbox-detonation jobs never delays fast header/link triage of new mail.
"""
from celery import Celery

from app.config import get_settings

settings = get_settings()

celery_app = Celery(
    "phishing_triage",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
    include=["app.workers.tasks"],  # ensures the worker process actually registers our tasks
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_acks_late=True,  # redeliver on worker crash mid-task
    worker_prefetch_multiplier=1,
    task_routes={
        "app.workers.tasks.scan_headers": {"queue": "fast"},
        "app.workers.tasks.scan_links": {"queue": "fast"},
        "app.workers.tasks.scan_attachments_static": {"queue": "fast"},
        "app.workers.tasks.score_and_remediate": {"queue": "fast"},
        "app.workers.tasks.submit_attachment_sandbox": {"queue": "slow_sandbox"},
        "app.workers.tasks.reconcile_missed_mail": {"queue": "maintenance"},
    },
    beat_schedule={
        # Safety net for missed/dropped webhooks (README §3.1.2)
        "reconcile-missed-mail-every-10-minutes": {
            "task": "app.workers.tasks.reconcile_missed_mail",
            "schedule": 600.0,
        },
    },
)
