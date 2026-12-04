# Headwire package repositories

Signed APT and RPM repositories at <https://pkgs.headwire.org>.

Project settings live in [config.toml](config.toml). Packages are verified before
signing repository metadata. Every retained release must be immutable.
Publication is manual on `main`; PRs and pushes run checks.

Run local checks:

```sh
bash scripts/check.sh
```
