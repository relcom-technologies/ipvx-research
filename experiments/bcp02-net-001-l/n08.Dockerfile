FROM alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache nftables python3 iproute2-minimal py3-pip \
    && python3 -m venv /opt/lab \
    && /opt/lab/bin/pip install --no-cache-dir --only-binary=:all: pycryptodome==4.2.0 \
    && /opt/lab/bin/python -c 'from Crypto.Hash import keccak'
