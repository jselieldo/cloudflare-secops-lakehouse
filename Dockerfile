FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    STREAMLIT_SERVER_HEADLESS=true \
    STREAMLIT_SERVER_PORT=8501 \
    STREAMLIT_SERVER_ADDRESS=0.0.0.0 \
    STREAMLIT_BROWSER_GATHER_USAGE_STATS=false \
    HOME=/home/secops

WORKDIR /app

# Create non-root user
RUN useradd --create-home --uid 10001 secops

COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir ".[dashboard]" \
    && chown -R secops:secops /app /home/secops

COPY --chown=secops:secops app ./app
COPY --chown=secops:secops .streamlit ./.streamlit

USER secops

# Pre-install DuckDB httpfs extension at image build time (no runtime download needed)
RUN python -c "import duckdb; con = duckdb.connect(); con.execute('INSTALL httpfs;')"

EXPOSE 8501

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8501/_stcore/health', timeout=3)"

CMD ["streamlit", "run", "app/dashboard.py", "--server.port=8501", "--server.address=0.0.0.0", "--server.headless=true"]
