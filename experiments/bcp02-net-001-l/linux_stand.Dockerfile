# x86_64 Debian 13, as on the BCP stand. Only for the offline trial in linux_trial.py.
FROM --platform=linux/amd64 debian@sha256:110eb7328fd5fe79e6ffe98b9049db1d444f645f6978f5b3575aefdf998d4dea
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 procps libseccomp2 nftables python3 python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/trial \
    && /opt/trial/bin/pip install --no-cache-dir --only-binary=:all: \
       pycryptodome==4.2.0 cryptography==50.0.2 cffi==2.1.1 pycparser==3.12
