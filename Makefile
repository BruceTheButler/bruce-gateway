.PHONY: build-release test

build-release:
	cargo build --release --locked --offline

test:
	sh tests/run.sh
