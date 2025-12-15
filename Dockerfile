FROM python:3.11-slim

RUN apt-get update && apt-get install -y openssl
RUN pip install cryptography pycryptodome

WORKDIR /app
COPY . /app

VOLUME ["/app/certs"]
RUN chmod +x entrypoint.sh

ENTRYPOINT ["./entrypoint.sh"]
