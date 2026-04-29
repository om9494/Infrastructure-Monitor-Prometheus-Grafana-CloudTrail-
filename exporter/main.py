from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

import boto3
import requests
from botocore.exceptions import BotoCoreError, ClientError
from prometheus_client import start_http_server

from cloudtrail_collector import collect_suspicious_events
from config import Config, load_config
from metrics import update_metrics

LOGGER = logging.getLogger("aws-security-monitor")


def main() -> None:
    _configure_logging()
    config = load_config()

    if config.use_mock:
        LOGGER.warning("AWS credentials not configured. Using mock CloudTrail events.")

    start_http_server(8000)
    LOGGER.info("Prometheus metrics server started on port 8000")

    sns_client = _create_sns_client(config)
    slack_session = requests.Session()

    seen_event_ids: Dict[str, datetime] = {}

    while True:
        cycle_end = datetime.now(timezone.utc)
        cycle_start = cycle_end - timedelta(minutes=config.lookback_minutes)

        try:
            events = collect_suspicious_events(config, cycle_start, cycle_end)
            new_events = _deduplicate_events(
                events, seen_event_ids, timedelta(minutes=config.lookback_minutes * 2)
            )
            new_events.sort(key=lambda item: item.get("timestamp", ""))

            update_metrics(new_events)

            for event in new_events:
                LOGGER.info("Detected event %s", _format_event(event))
                if event.get("severity") == "critical":
                    _send_sns_alert(sns_client, config.sns_topic_arn, event)
                    _send_slack_alert(slack_session, config.slack_webhook_url, event)

        except Exception:
            LOGGER.exception("Unexpected error while processing events")

        time.sleep(config.poll_interval)


def _configure_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )


def _create_sns_client(config: Config):
    if not config.sns_topic_arn or config.use_mock:
        return None

    try:
        return boto3.client(
            "sns",
            region_name=config.aws_default_region,
            aws_access_key_id=config.aws_access_key_id,
            aws_secret_access_key=config.aws_secret_access_key,
        )
    except (BotoCoreError, ClientError) as exc:
        LOGGER.exception("Failed to create SNS client: %s", exc)
        return None


def _send_sns_alert(client, topic_arn: Optional[str], event: dict) -> None:
    if not client or not topic_arn:
        return

    message = (
        "AWS Security Alert\n"
        f"Type: {event.get('event_type')}\n"
        f"Severity: {event.get('severity')}\n"
        f"Time: {event.get('timestamp')}\n"
        f"Source IP: {event.get('source_ip')}\n"
        f"User: {event.get('user')}\n"
    )

    try:
        client.publish(
            TopicArn=topic_arn,
            Subject=f"AWS Security Alert: {event.get('event_type')}",
            Message=message,
        )
    except (BotoCoreError, ClientError) as exc:
        LOGGER.exception("Failed to publish SNS alert: %s", exc)


def _send_slack_alert(session: requests.Session, webhook_url: Optional[str], event: dict) -> None:
    if not webhook_url:
        return

    payload = {
        "text": (
            "AWS Security Alert\n"
            f"Type: {event.get('event_type')}\n"
            f"Severity: {event.get('severity')}\n"
            f"Time: {event.get('timestamp')}\n"
            f"Source IP: {event.get('source_ip')}\n"
            f"User: {event.get('user')}"
        )
    }

    try:
        response = session.post(webhook_url, json=payload, timeout=10)
        response.raise_for_status()
    except requests.RequestException as exc:
        LOGGER.exception("Failed to send Slack alert: %s", exc)


def _format_event(event: dict) -> str:
    return (
        f"type={event.get('event_type')} "
        f"severity={event.get('severity')} "
        f"user={event.get('user')} "
        f"source_ip={event.get('source_ip')} "
        f"time={event.get('timestamp')}"
    )


def _deduplicate_events(
    events: List[dict],
    seen_event_ids: Dict[str, datetime],
    max_age: timedelta,
) -> List[dict]:
    now = datetime.now(timezone.utc)
    cutoff = now - max_age

    for key, seen_at in list(seen_event_ids.items()):
        if seen_at < cutoff:
            del seen_event_ids[key]

    new_events: List[dict] = []
    for event in events:
        event_key = _event_key(event)
        if event_key in seen_event_ids:
            continue
        seen_event_ids[event_key] = now
        new_events.append(event)

    return new_events


def _event_key(event: dict) -> str:
    base_id = event.get("event_id") or "unknown"
    event_type = event.get("event_type") or "unknown"
    timestamp = event.get("timestamp") or "unknown"
    source_ip = event.get("source_ip") or "unknown"
    user = event.get("user") or "unknown"
    return f"{base_id}|{event_type}|{timestamp}|{source_ip}|{user}"


if __name__ == "__main__":
    main()
