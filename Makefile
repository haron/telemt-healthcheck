# build: static Linux binary in target/linux-$(ARCH)/release/ (musl, via docker; native on arm64 hosts)
ARCH ?= arm64
# build-macos: universal (arm64 + x86_64) binary in target/macos/. rustup and its toolchain live in
# target/rustup, so a Homebrew rust (one target only) stays untouched
RUSTUP_ENV := RUSTUP_HOME=$(CURDIR)/target/rustup CARGO_HOME=$(CURDIR)/target/rustup/cargo PATH=$(CURDIR)/target/rustup/cargo/bin:$$PATH
MACOS_TARGETS := aarch64-apple-darwin x86_64-apple-darwin

.PHONY: build build-macos test linter clean

build:
	docker run --rm --platform linux/$(ARCH) -v "$(CURDIR)":/src -w /src -v telemt-healthcheck-cargo:/usr/local/cargo/registry -e CARGO_TARGET_DIR=/src/target/linux-$(ARCH) rust:alpine cargo build --release --locked
	file target/linux-$(ARCH)/release/telemt-healthcheck

build-macos: target/rustup/cargo/bin/cargo
	$(RUSTUP_ENV) cargo build --release --locked $(addprefix --target ,$(MACOS_TARGETS))
	mkdir -p target/macos
	lipo -create -output target/macos/telemt-healthcheck $(foreach T,$(MACOS_TARGETS),target/$(T)/release/telemt-healthcheck)
	file target/macos/telemt-healthcheck

target/rustup/cargo/bin/cargo:
	mkdir -p target/rustup
	curl -fsSL -o target/rustup/rustup-init https://static.rust-lang.org/rustup/dist/$(subst arm64,aarch64,$(shell uname -m))-apple-darwin/rustup-init
	chmod +x target/rustup/rustup-init
	$(RUSTUP_ENV) target/rustup/rustup-init -y --no-modify-path --profile minimal --default-toolchain stable $(addprefix --target ,$(MACOS_TARGETS))

test:
	cargo test --locked

linter:
	cargo fmt --check
	cargo clippy --locked --all-targets -- -D warnings

# clean: everything in target/ except the rustup toolchain (slow to re-download)
clean:
	[ ! -d target ] || find target -mindepth 1 -maxdepth 1 ! -name rustup -exec rm -rf {} +
