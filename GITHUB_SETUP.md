# Repository and Agent installation

This repository is already published at https://github.com/datarelay-labs/datarelay-link. Do not initialize a second repository or push directly to `main`; use the repository's normal reviewed branch and pull request workflow.

Never commit runtime secrets such as `server_token`, enrollment files, `frpc.toml`, `registry.json`, or `access-info.txt`.

For current Server installation and exact-source selection, follow [Installation](docs/INSTALLATION.md) and [Upgrade](docs/UPGRADE.md). Do not use mutable `main` or an unverified package.

For Agent enrollment, use the installed Server's `set enrollment zero-touch` flow. The Server issues a platform-specific command bound to its current artifact and trust material. Agent downloads, verification, installation and enrollment continue through that Server; do not fetch `bootstrap-client.sh` directly from raw GitHub.
