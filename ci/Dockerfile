FROM rust:1.100-trixie
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3-dev python3-venv libudev-dev libssl-dev pkg-config && rm -rf /var/lib/apt/lists/*
WORKDIR /probe
RUN python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}" CARGO_PROFILE_DEV_DEBUG=0
COPY requirements.txt .
RUN pip install -r requirements.txt pexpect
COPY .work/mittelblau /fixture
RUN cargo build --locked --manifest-path /fixture/tests/test-server/Cargo.toml && \
    cp /fixture/tests/test-server/target/debug/mittelblau-test-server /usr/local/bin/
COPY .work/libhimmelblau .work/libhimmelblau
COPY .work/msal_example .work/msal_example
COPY Cargo.lock Cargo.toml ./
COPY native native
COPY entra_probe entra_probe
RUN cargo build --locked && cp target/debug/lib_probe_native.so entra_probe/_probe_native.so
COPY tests tests
COPY ci/mittelblau.py ci/
RUN python -m unittest discover -s tests -v
CMD ["python", "-m", "ci.mittelblau", "/usr/local/bin/mittelblau-test-server"]
