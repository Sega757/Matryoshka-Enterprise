FROM python:3.12-slim
WORKDIR /app
RUN adduser --disabled-password --gecos "" --uid 10001 matryoshka
COPY requirements.txt pyproject.toml ./
RUN pip install --no-cache-dir -r requirements.txt
COPY schemas/ ./schemas/
COPY skills/ ./skills/
COPY src/ ./src/
RUN mkdir -p /app/data && chown -R matryoshka:matryoshka /app
ENV PYTHONPATH=/app/src
USER matryoshka
CMD ["python", "-m", "matryoshka.application.cli"]
