from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List
from uuid import uuid4

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from config import Config

IAM_POLICY_EVENTS = {
    "PutUserPolicy",
    "AttachUserPolicy",
    "CreateUser",
    "DeleteUser",
}
SECURITY_GROUP_EVENTS = {
    "AuthorizeSecurityGroupIngress",
    "RevokeSecurityGroupIngress",
}
S3_BUCKET_POLICY_EVENTS = {
    "PutBucketPolicy",
    "DeleteBucketPolicy",
}
FAILED_AUTH_CODES = {
    "Client.UnauthorizedOperation",
    "AccessDenied",
}


def collect_suspicious_events(
    config: Config, start_time: datetime, end_time: datetime
) -> List[Dict[str, Any]]:
    if config.use_mock:
        logging.info("Using mock CloudTrail data because AWS credentials are not configured.")
        return _generate_mock_events()

    try:
        raw_events = _lookup_events(config, start_time, end_time)
        parsed_events = [_parse_cloudtrail_event(event) for event in raw_events]
        return _detect_suspicious_events(parsed_events)
    except (BotoCoreError, ClientError) as exc:
        logging.exception("CloudTrail lookup failed: %s", exc)
        return _generate_mock_events()


def _lookup_events(config: Config, start_time: datetime, end_time: datetime) -> List[Dict[str, Any]]:
    client = boto3.client(
        "cloudtrail",
        region_name=config.aws_default_region,
        aws_access_key_id=config.aws_access_key_id,
        aws_secret_access_key=config.aws_secret_access_key,
    )

    events: List[Dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: Dict[str, Any] = {
            "StartTime": start_time,
            "EndTime": end_time,
            "MaxResults": 50,
        }
        if next_token:
            params["NextToken"] = next_token

        response = client.lookup_events(**params)
        events.extend(response.get("Events", []))

        next_token = response.get("NextToken")
        if not next_token:
            break

    return events


def _parse_cloudtrail_event(raw_event: Dict[str, Any]) -> Dict[str, Any]:
    detail: Dict[str, Any] = {}
    cloudtrail_event = raw_event.get("CloudTrailEvent")
    if cloudtrail_event:
        try:
            detail = json.loads(cloudtrail_event)
        except json.JSONDecodeError:
            logging.warning("Failed to parse CloudTrailEvent JSON for %s", raw_event.get("EventId"))

    event_time = _parse_event_time(raw_event.get("EventTime") or detail.get("eventTime"))
    user_identity = detail.get("userIdentity") if isinstance(detail.get("userIdentity"), dict) else {}

    event_id = raw_event.get("EventId") or detail.get("eventID") or detail.get("eventId")
    if not event_id:
        event_id = str(uuid4())

    return {
        "event_id": event_id,
        "event_name": raw_event.get("EventName") or detail.get("eventName"),
        "event_time": event_time,
        "source_ip": detail.get("sourceIPAddress") or raw_event.get("SourceIPAddress"),
        "user": user_identity.get("userName")
        or user_identity.get("arn")
        or raw_event.get("Username"),
        "user_type": user_identity.get("type"),
        "error_code": detail.get("errorCode") or raw_event.get("ErrorCode"),
    }


def _parse_event_time(value: Any) -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    if isinstance(value, str):
        try:
            if value.endswith("Z"):
                value = value[:-1] + "+00:00"
            parsed = datetime.fromisoformat(value)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except ValueError:
            return datetime.now(timezone.utc)

    return datetime.now(timezone.utc)


def _format_timestamp(event_time: datetime) -> str:
    return event_time.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _detect_suspicious_events(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    suspicious: List[Dict[str, Any]] = []

    for event in events:
        event_name = (event.get("event_name") or "").strip()
        user_type = event.get("user_type")
        error_code = event.get("error_code")

        if event_name == "ConsoleLogin" and user_type == "Root":
            suspicious.append(_build_structured_event(event, "root_login", "critical"))

        if event_name in IAM_POLICY_EVENTS:
            structured = _build_structured_event(event, "iam_policy_change", "high")
            structured["change_type"] = event_name
            suspicious.append(structured)

        if error_code in FAILED_AUTH_CODES:
            suspicious.append(_build_structured_event(event, "failed_auth", "medium"))

        if event_name in SECURITY_GROUP_EVENTS:
            suspicious.append(_build_structured_event(event, "security_group_change", "high"))

        if event_name in S3_BUCKET_POLICY_EVENTS:
            suspicious.append(_build_structured_event(event, "s3_bucket_policy_change", "high"))

    return suspicious


def _build_structured_event(
    event: Dict[str, Any], event_type: str, severity: str
) -> Dict[str, Any]:
    event_time = event.get("event_time") or datetime.now(timezone.utc)
    return {
        "event_type": event_type,
        "severity": severity,
        "timestamp": _format_timestamp(event_time),
        "source_ip": event.get("source_ip") or "unknown",
        "user": event.get("user") or "unknown",
        "event_id": event.get("event_id"),
        "event_name": event.get("event_name"),
    }


def _generate_mock_events() -> List[Dict[str, Any]]:
    now = datetime.now(timezone.utc)
    parsed_events = [
        {
            "event_id": str(uuid4()),
            "event_name": "ConsoleLogin",
            "event_time": now,
            "source_ip": "203.0.113.10",
            "user": "root",
            "user_type": "Root",
            "error_code": None,
        },
        {
            "event_id": str(uuid4()),
            "event_name": "PutUserPolicy",
            "event_time": now,
            "source_ip": "198.51.100.25",
            "user": "alice",
            "user_type": "IAMUser",
            "error_code": None,
        },
        {
            "event_id": str(uuid4()),
            "event_name": "ConsoleLogin",
            "event_time": now,
            "source_ip": "192.0.2.55",
            "user": "bob",
            "user_type": "IAMUser",
            "error_code": "AccessDenied",
        },
        {
            "event_id": str(uuid4()),
            "event_name": "AuthorizeSecurityGroupIngress",
            "event_time": now,
            "source_ip": "203.0.113.44",
            "user": "security-admin",
            "user_type": "IAMUser",
            "error_code": None,
        },
        {
            "event_id": str(uuid4()),
            "event_name": "PutBucketPolicy",
            "event_time": now,
            "source_ip": "198.51.100.87",
            "user": "storage-admin",
            "user_type": "IAMUser",
            "error_code": None,
        },
    ]

    return _detect_suspicious_events(parsed_events)
