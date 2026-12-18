# Git Security Monitor

Developers supervising independent clients select repositories per workspace and receive weekly action lists and critical alerts. Each finding can become a scoped prompt for an agent. Never combine client data in a report.

## Platform

CLI and self-hosted web. The dashboard is read-only by default for reviewing findings and preparing fixes. A local operator can opt into manual scans of the selected workspace. Scheduling and delivery run independently of the browser.

## Stack

Initial implementation uses Bun, TypeScript, SQLite, Trivy and Docker. No AI account required.
