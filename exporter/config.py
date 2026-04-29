from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional

from dotenv import load_dotenv


def _normalize_optional(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    value = value.strip()
    return value if value else None


def _parse_int(value: Optional[str], default: int) -> int:
    if value is None or value.strip() == "":
        return default
    try:
        return int(value)
    except ValueError:
        return default


@dataclass(frozen=True)
class Config:
    aws_access_key_id: Optional[str]
    aws_secret_access_key: Optional[str]
    aws_default_region: Optional[str]
    aws_account_id: Optional[str]
    sns_topic_arn: Optional[str]
    slack_webhook_url: Optional[str]
    poll_interval: int
    lookback_minutes: int

    @property
    def use_mock(self) -> bool:
        return not (
            self.aws_access_key_id and self.aws_secret_access_key and self.aws_default_region
        )


def load_config() -> Config:
    load_dotenv(override=False)

    return Config(
        aws_access_key_id=_normalize_optional(os.getenv("AWS_ACCESS_KEY_ID")),
        aws_secret_access_key=_normalize_optional(os.getenv("AWS_SECRET_ACCESS_KEY")),
        aws_default_region=_normalize_optional(os.getenv("AWS_DEFAULT_REGION")),
        aws_account_id=_normalize_optional(os.getenv("AWS_ACCOUNT_ID")),
        sns_topic_arn=_normalize_optional(os.getenv("SNS_TOPIC_ARN")),
        slack_webhook_url=_normalize_optional(os.getenv("SLACK_WEBHOOK_URL")),
        poll_interval=max(1, _parse_int(os.getenv("POLL_INTERVAL"), 60)),
        lookback_minutes=max(1, _parse_int(os.getenv("LOOKBACK_MINUTES"), 5)),
    )
