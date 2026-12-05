.PHONY: prepare build test

prepare:
	python3 scripts/prepare.py

build: prepare
	cargo build --locked --release
	cp target/release/lib_probe_native.so entra_probe/_probe_native.so

test: prepare
	cargo test --locked
	python3 -m unittest discover -s tests -v
