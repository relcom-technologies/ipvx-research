FROM alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS parser
RUN apk add --no-cache gcc musl-dev
COPY experiments/wire-001/ /src/
RUN cc -std=c99 -O2 -Wall -Wextra -Werror -pedantic /src/ipvx.c /src/capture.c -o /capture

FROM alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache iproute2-minimal python3 py3-pip \
    && python3 -m venv /opt/lab
COPY bcp/requirements.lock /deps/
RUN /opt/lab/bin/pip install --no-cache-dir --only-binary=:all: -r /deps/requirements.lock \
    && /opt/lab/bin/python -c 'from cryptography.hazmat.primitives.asymmetric import ed25519'
COPY --from=parser /capture /usr/local/bin/capture
