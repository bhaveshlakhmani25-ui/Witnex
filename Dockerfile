# Image for every Witnex zone container (red, blue, broker, mock model). Code is mounted read-only at /app;
# containers run as uid 65534 via --user in witnex/run.py.
FROM python:3.12-slim
