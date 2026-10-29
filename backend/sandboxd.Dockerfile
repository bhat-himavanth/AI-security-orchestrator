# The sandbox (Layer 4): Chromium driven by Playwright, as an unprivileged user, with nothing of the project in it
# but the small package app/sandboxd (no data, no keys, no database).
FROM python:3.12-slim-bookworm
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/pw PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
# apt over https: some networks block the plain-http port 80 that Debian uses by default
RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources \
 && echo 'Acquire::Retries "3";' > /etc/apt/apt.conf.d/80retries \
 && pip install --no-cache-dir playwright==1.56.0 \
 && playwright install --with-deps chromium \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/*
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin sandbox
WORKDIR /srv
COPY app/__init__.py app/__init__.py
COPY app/sandboxd app/sandboxd
USER sandbox
EXPOSE 8090
CMD ["python", "-m", "app.sandboxd.server"]
