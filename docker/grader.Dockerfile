FROM python:3.12-slim

RUN useradd --create-home --uid 1001 --shell /usr/sbin/nologin grader \
    && pip install --no-cache-dir pytest==8.3.4

USER 1001:1001
WORKDIR /workspace
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["pytest", "-q", "-p", "no:cacheprovider"]
