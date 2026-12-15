FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml ./
COPY agentshield_agents ./agentshield_agents
RUN pip install --no-cache-dir .
RUN useradd --system --uid 10001 runner && mkdir /data && chown runner /data
USER runner
ENV RUNS_DB=/data/runs.db
CMD ["python", "-m", "agentshield_agents.runner"]
