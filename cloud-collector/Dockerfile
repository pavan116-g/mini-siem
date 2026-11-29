# MiniSIEM cloud collector (stage C2): CloudTrail LookupEvents -> OpenSearch cloud-*.
FROM python:3.12-slim-bookworm

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY collector.py .

# run as an unprivileged user; /data holds the checkpoint (a Docker volume)
RUN useradd --uid 10001 --no-create-home collector && mkdir -p /data && chown collector /data
USER collector

ENV PYTHONUNBUFFERED=1
CMD ["python", "-u", "collector.py"]
