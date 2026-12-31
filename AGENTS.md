# repsheet agent guidelines

## Project context

Repsheet enforces reputation decisions (block, allow, mark) on actors at the
edge: nginx acts on them in memory, and detectors or people write them to
Valkey or Redis. See `README.md` and `docs/`.

- `nginx/`: the nginx module (C), including the bot verifier in `nginx/src/bot_verifier/`
- `redis/`: the Valkey/Redis module (`repsheet.so`); `common/`: C code shared with nginx
- `admin/`: the admin web UI (Rust); `detectors/passive/`: passive detectors (Rust workspace)
- `bench/`: benchmarks (Rust); `tests/`: pytest suite run with `uv`
- `examples/`: Docker Compose setup and configs; `script/`: bootstrap and version scripts

## Build and checks

Needs a C compiler, make, a Rust toolchain (1.88 or later) and `uv`.

- `make bootstrap`: fetch and build pinned hiredis, Valkey and nginx into `.deps/`
- `make`: build the module, nginx, admin UI and passive detectors
- `make test`: full test suite (after `make bootstrap`); narrower targets are
  `test-module`, `test-nginx`, `test-admin` and `test-passive`
- `make sanitize`: the suite with ASan/UBSan
- CI lint, run in `admin/` and in `detectors/passive/`:
  `cargo fmt --check && cargo clippy --all-targets -- -D warnings`
- `make format`: rewrites `common/`, `redis/src/`, `admin/` and `detectors/passive/` in place

## Pitfalls

- Pushing a `v*` tag runs the release workflow, which publishes a GitHub Release.
- `make bump VERSION=x.y.z` sets the version in the module and the Rust crates; do not edit them one by one.
- The nginx module follows nginx's own style; do not run `clang-format` on `nginx/`.
- `script/bootstrap` builds nginx with `-Werror`, so compiler warnings fail the build.
- `make clean` removes build outputs; `make distclean` also deletes `.deps/`.

## Maintaining agent instructions

This file is the shared repository guidance. Keep tool-specific instruction
files focused on loading or referring to these guidelines so that assistants
receive consistent instructions.

The full set of AI rules files is:

- `AGENTS.md`
- `CLAUDE.md`
- `GEMINI.md`
- `.github/copilot-instructions.md`
- `.amazonq/rules/project.md`
- `.aider.conf.yml`

Whenever asked to add or update AI rules files, cover the full set.
