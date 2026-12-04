FROM python:3.10-slim-bookworm@sha256:5be5aaecb962a41567bc8041f1e9e3432cb085b037fe057f9a562630b2e4b370
WORKDIR /opt/nginx2root
RUN python3 -c 'import ctypes, ssl, sys; assert sys.version_info[:2] == (3, 10); assert ctypes.sizeof(ctypes.c_void_p) == 8; assert ssl.OPENSSL_VERSION_INFO[0] == 3; ctypes.CDLL("libssl.so.3")'
COPY poc/accounting_probe.py ./accounting_probe.py
ENTRYPOINT ["python3", "-u", "/opt/nginx2root/accounting_probe.py"]
