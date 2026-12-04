FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1
WORKDIR /attacks
COPY run.sh enumerate.py credstuff.py sqli.py watch.py ./
RUN chmod +x run.sh
ENTRYPOINT ["/bin/sh", "/attacks/run.sh"]
