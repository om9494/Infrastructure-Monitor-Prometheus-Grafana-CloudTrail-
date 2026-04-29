# AWS Security Monitor

AWS Security Monitor is a lightweight Python service that polls AWS CloudTrail for suspicious activity, exports Prometheus metrics, and visualizes security signals in Grafana. It also sends critical alerts via SNS and Slack while logging all detections to the console for fast triage.

## Architecture

+----------------------+        +---------------------+        +------------------+
| AWS CloudTrail API   |  --->  | Security Exporter   |  --->  | Prometheus       |
+----------------------+        +---------------------+        +------------------+
                                      |     |                          |
                                      |     +--> SNS / Slack Alerts    v
                                      |                        +------------------+
                                      +----------------------->| Grafana Dashboard|
                                                               +------------------+

## Prerequisites

- AWS account with CloudTrail enabled
- IAM permissions: cloudtrail:LookupEvents and sns:Publish (if using SNS alerts)
- Docker and Docker Compose
- Optional: Slack Incoming Webhook URL for alerts

## Setup

1. Clone this repository.
2. Copy .env.example to .env and fill in the required values.
3. Start the stack:
   - docker-compose up --build

If AWS credentials are not configured, the exporter will use mock data so the stack still runs locally for demo purposes.

## Access

- Grafana: http://localhost:3000 (admin / admin)
- Prometheus: http://localhost:9090



## Tech Stack Badges

![Python](https://img.shields.io/badge/Python-3.11-blue)
![Prometheus](https://img.shields.io/badge/Prometheus-metrics-orange)
![Grafana](https://img.shields.io/badge/Grafana-dashboards-orange)
![Docker](https://img.shields.io/badge/Docker-compose-blue)
![AWS](https://img.shields.io/badge/AWS-CloudTrail-yellow)
