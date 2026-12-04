

dev-build: clean dev-build-package


dev-build-package:
	maturin develop

clean:
	rm ./python/pykyber/*.so
	rm -rf ./target/

benchmark:
	.venv/bin/maturin develop --release
	.venv/bin/python performance-tests/benchmark.py