FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --create-home --uid 10001 soc
WORKDIR /opt/soc
COPY pyproject.toml README.md ./
COPY soc ./soc
RUN pip install --no-cache-dir . && mkdir -p /logs && chown soc:soc /logs
USER soc
EXPOSE 9108
HEALTHCHECK --interval=15s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9108/healthz', timeout=2)" || exit 1
ENTRYPOINT ["python", "-m", "soc"]
CMD ["--help"]
