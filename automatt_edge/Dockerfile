# Build context is this folder. app/ is not in git: sync.py copies the agent
# and its vendored dependencies in from edge/, so there is one copy of the code.
FROM ghcr.io/home-assistant/base-python:3.14-alpine3.24

ENV PYTHONPATH=/opt/automatt:/opt/automatt/vendor \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

COPY app/ /opt/automatt/
COPY run.sh /run.sh
RUN chmod a+x /run.sh

CMD ["/run.sh"]
