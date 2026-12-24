# Contributing to ulat

ulat serves Macs over AppleTalk from Linux user space. It is written in Rust and uses only
the standard library.

## How changes are made

- Branch from `dev` and open a pull request into `dev`. The checks must pass before it
  goes in.
- A pull request from `dev` into `main` makes a release. Pull requests into `main` come
  only from `dev`, and the checks fail for any other branch.
- The release is the version in the workspace `Cargo.toml`, under `[workspace.package]`.
  Raise it in `dev` before the pull request into `main`, and run `cargo build` so that
  `Cargo.lock` has the new version too. If that version is already released, merging into
  `main` makes no release.
- Say what you tested, and with which Macs, System versions or emulators.

## Release notes

The description of the pull request from `dev` into `main` becomes the release notes.
Write it as a list of what's new, the way earlier releases have it. The release adds the
heading "What's new" above it and a paragraph about the archives below it, so leave those
out. You can edit the description until the pull request is merged.

The release builds and tests ulat on x86_64 and on aarch64, each natively. It tags the
merge commit `vX.Y.Z` and makes the GitHub release "ulat X.Y.Z". The release has
`ulat-X.Y.Z-x86_64-linux.tar.gz` and `ulat-X.Y.Z-aarch64-linux.tar.gz` and their
`SHA256SUMS`. Each archive holds the three programs as static musl binaries, with the
README and LICENSE.

## The checks

Every pull request runs these:

- The tests, with `cargo test --release`, on x86_64 and on aarch64. They use the musl
  targets and the Rust version from the `Dockerfile`.
- A build of the three Docker images.
- Clippy. It reports warnings in the pull request but doesn't fail it yet.
- cargo-deny, which checks `Cargo.lock` against the RustSec advisory database. Any
  advisory fails it.
- CodeQL, for the Rust code, the Python script and the workflows. It also runs once a
  week.

Dependabot opens pull requests into `dev` for new crates, base images and actions.

## Licenses

ulat is under the MIT License. Code from elsewhere must be under a license compatible with
it, and carries its license text in the file and in the repository.
