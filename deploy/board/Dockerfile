# The Bantime results board as a container (read-only; holds the Flagsmith key server-side).
FROM python:3.12-slim
COPY pyproject.toml README.md LICENSE /src/
COPY src /src/src
RUN pip install --no-cache-dir /src && useradd -r -u 10001 board
USER board
EXPOSE 8150
ENTRYPOINT ["bantime"]
CMD ["board"]
