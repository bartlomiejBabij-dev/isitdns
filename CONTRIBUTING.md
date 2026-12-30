# Contributing

Error messages, wrong answers and pull requests are all welcome.

You need Go 1.22 or newer and nothing else. There are no dependencies, and it should stay that way.

```sh
make test    # what CI checks, about ten seconds
make build   # ./isitdns
make docs    # rewrites docs/ and the examples in README.md after a change of the output
```

On Windows without `make`, run `go test ./...`.

The tests never touch the real network. `tests/lab` is a small fake internet on 127.0.0.1, with DNS servers, web servers, a proxy and a certificate authority. Every test gets its own and breaks it in one way.

## How it works

| Package | Its question | |
|---|---|---|
| `internal/target` | What did the user mean? | a host, a URL, a connection string, an error message |
| `internal/probe` | What is going on? | facts, layer by layer: DNS, proxy, TCP, TLS, HTTP |
| `internal/verdict` | What does that mean? | facts in, verdict out; all the wording is here |
| `internal/ui` | How does it look? | text, colors, JSON |
| `internal/cli` | | flags, pipes, exit codes |

The important line runs between `probe` and `verdict`. The first uses the network and has no opinions, the second has opinions and never uses the network. `internal/dns` is a small DNS client, because the one in Go hides which server said what.

## Teach it an error message

1. Add the message to `tests/extract_test.go`, exactly as the program prints it, with the target you expect. Replace names that are not public.
2. Run `make test`. If it passes, the message was understood already. Keep the test anyway.
3. If not, add a pattern to `internal/target/extract.go`, next to its relatives.

## Add a verdict

1. Break the lab in `tests/scenarios_test.go`: one scenario, with what the user types and the code of the verdict.
2. Write the verdict in `internal/verdict`. If a fact is missing, collect it in `internal/probe`.
3. Run `make docs` and read the report in `docs/verdicts.md` as somebody who has had a bad day.

What makes a good verdict:

- The headline continues "It's DNS." or "It's not DNS." in a few words that a beginner understands.
- **Why** says what was seen, not what is suspected. If two causes look the same from here, it names both.
- **Who** is one party. When in doubt, don't blame the user.
- **Fix** starts with what helps most often, as a command that can be copied, if there is one.
- No fact, address or name is made up. "It may be" is fine, a wrong "it is" costs somebody an hour.

## Release

Add a section to `CHANGELOG.md`, then:

```sh
git tag v1.2.3 && git push origin v1.2.3
```

Or publish a release with a new tag on GitHub. Either way GitHub Actions tests and builds it, attaches the files and takes that section as the release notes.
