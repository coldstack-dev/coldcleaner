# Contributing

Bug reports and pull requests are welcome. Open an issue on this repository using the bug report template. Remove hostnames, usernames, personal paths and credentials from any report or log you paste.

For a pull request:

1. Keep changes small. The Python controller uses only the standard library. The [native CLI](docs/native.md) uses locked Rust dependencies.
2. Add or update a test for the behavior you changed.
3. Follow the [development setup](README.md#development) and run `python3 -m unittest discover -s tests -v`. Tests must use temporary data, local bare Git remotes and fake hosts, never real machines, archive storage or GitHub.

Report security problems privately as described in `SECURITY.md`, not in a public issue.

By submitting a contribution you agree to license it under the MIT License in `LICENSE`.
