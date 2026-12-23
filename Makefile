LOCK := flock $(HOME)/.cache/kagi-build.lock

.PHONY: fmt lint test gate gate/all

fmt:
	cargo fmt
	npm run format

lint:
	cargo fmt --check
	$(LOCK) cargo clippy --all-targets --all-features --locked -- -D warnings
	npm run check
	npm run lint

test:  ## Also regenerates the TypeScript wire types in ts/generated
	$(LOCK) cargo test --locked
	$(LOCK) cargo test --locked --features serde
	npm test

gate:  ## Lint and test, as the push hook does. Skipped when this exact tree already passed
	@$$(command -v gate-once && echo --) make --no-print-directory gate/all

gate/all: lint test
