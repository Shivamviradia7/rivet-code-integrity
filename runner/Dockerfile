# Build only on the dedicated worker. The service requires an immutable image digest.
FROM python:3.13-slim
COPY rivet /opt/rivet/rivet
COPY runner/entry.py /opt/rivet/entry.py
RUN chmod -R a-w /opt/rivet && mkdir -p /work && chmod 1777 /work
USER 65532:65532
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/python", "-I", "/opt/rivet/entry.py"]
