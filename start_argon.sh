#!/usr/bin/env bash
set -e
echo "============================================================"
echo "  PROJECT ARGON v3.1 - OSINT ISOLATION WORKSTATION"
echo "============================================================"
(cd backend && uvicorn main:app --host 127.0.0.1 --port 8000 --reload) &
(cd frontend && npm run dev) &
wait
