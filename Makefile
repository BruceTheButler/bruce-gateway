.PHONY: build-release test

build-release:
	cargo build --release --locked --offline

test:
	sh tests/run.sh
	python3 -B tests/workspace_file_smoke.py
