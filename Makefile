.PHONY: build package install fmt vet test check qualify docker-build docker-check ui ui-check

ifeq ($(OS),Windows_NT)
SHELL := sh
PREFIX ?= $(LOCALAPPDATA)/Programs/graphit-broker
else
PREFIX ?= /usr/local/bin
endif
HOST_BINARY := graphit-broker$(if $(filter Windows_NT,$(OS)),.exe,)
PACKAGE_DIR := .build/installer-package

build:
	cargo run --locked --quiet -p xtask -- build --output "$(HOST_BINARY)"

# Package the built executable once for install and docker-build.
# xtask package requires an output directory that does not exist yet.
package: build
	rm -rf "$(PACKAGE_DIR)"
	cargo run --release --locked --offline --quiet -p xtask -- package \
	  --binary "./$(HOST_BINARY)" --output "$(PACKAGE_DIR)"

install: package
	@set -eu; \
	set -- "$(PACKAGE_DIR)"/*.tar.?z; \
	[ "$$#" -eq 1 ] && [ -f "$$1" ]; \
	archive=$$1; \
	mkdir -p "$(PREFIX)"; \
	if [ "$(OS)" = Windows_NT ]; then \
	  powershell.exe -NoProfile -ExecutionPolicy Bypass -File install.ps1 -Archive "$$archive" -InstallDir "$(PREFIX)"; \
	elif [ -w "$(PREFIX)" ]; then \
	  sh install.sh --archive "$$archive" --install-dir "$(PREFIX)"; \
	else \
	  sudo sh install.sh --archive "$$archive" --install-dir "$(PREFIX)"; \
	fi

fmt:
	cargo fmt --all

vet:
	cargo clippy --locked --offline --workspace --all-targets -- -D warnings

test:
	cargo test --locked --offline --workspace --all-targets --no-fail-fast

check:
	cargo run --locked --offline --quiet --target host-tuple -p xtask -- hook pre-push

qualify:
	cargo run --locked --quiet --target host-tuple -p xtask -- qualify

docker-build: package
	@set -eu; \
	context=$$(mktemp -d); \
	trap 'rm -rf "$$context"' EXIT HUP INT TERM; \
	cp Dockerfile .dockerignore docker-entrypoint.sh "$$context/"; \
	cp -R "$(PACKAGE_DIR)" "$$context/installer-package"; \
	docker build -t graphit-broker:dev "$$context"

docker-check:
	cargo test --locked --offline -j4 -p broker-server --test container -- --ignored --exact broker_native_container_contract --test-threads=1

# The administration console (ui/) builds into the one page the Broker embeds:
# crates/broker-presence/assets/admin/index.html. Commit it with the sources.
ui:
	npm --prefix ui ci
	npm --prefix ui run build

ui-check:
	npm --prefix ui run check
