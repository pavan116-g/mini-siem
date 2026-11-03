# Mini SIEM detector (Stage 5): polls OpenSearch, evaluates rules, writes alerts.
FROM python:3.12-slim-bookworm

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Code is baked in; rules/ is also bind-mounted in compose so you can edit
# rules and restart without rebuilding the image.
COPY . .

ENV PYTHONUNBUFFERED=1
CMD ["python", "-u", "main.py"]
