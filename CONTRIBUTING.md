# Contributing

kemspotter is open source under the MIT licence. If it tells you something
wrong, or something in it is broken, a report or a fix is welcome.

## Reporting a wrong result or a fault

Open an issue at <https://github.com/kemspotter/kemspotter/issues> and say:

- the version (`kemspotter --version`), and whether you used the program or
  the web page;
- the command you ran, or what you typed into the page;
- what it said, and what you expected it to say.

An issue is public. Name the host if it is yours, or if you are content for
its name to be read by anyone. If it is not, describe what answers for it
instead: the server software, the TLS library and its version, and the CDN or
load balancer in front of it. That is usually enough to find the fault.

A problem in the survey's figures or its method is reported the same way.

## Reporting a security problem

Do not open a public issue for a problem that would let someone misuse the
web checker or the program. Use "Report a vulnerability" on the repository's
Security tab, which reaches the maintainer in private.

## Where things are

| Folder | What it holds |
| --- | --- |
| `cmd/kemspotter` | The program's entry point. It hands over to `internal/cli`. |
| `internal/cli` | The command line: the flags, the terminal output, the build gate. |
| `internal/scan` | Measuring one server: the hellos, the answers, what answered, the grade. |
| `internal/survey` | The survey: the sample, the estimates, the report and the data. |
| `internal/checker` | The web checker that `--serve` runs, with its page in `web/`. |
| `internal/term` | Colours and text wrapping for the terminal. |
| `internal/version` | The version number, which the release tool reads too. |
| `extension` | The Chrome extension, which asks a checker. |
| `validate` | The check of the probe against a real browser. |
| `tools/release` | Builds the archives attached to a release. |

The published survey is at the top: `PQC-ADOPTION.md` is the report and
`survey.json` its data, with `validation.json` from the browser check.

## Sending a fix

1. Fork the repository and make a branch.
2. Make the change, with a test that fails without it.
3. Run the checks below. All of them have to pass.
4. Open a pull request that says what was wrong and how the change puts it
   right.

```
gofmt -l .                  # prints nothing when the code is formatted
go vet ./...
go test ./...
node validate/selftest.js
node extension/selftest.js
```

A few rules keep the project what it is:

- **No dependencies.** The program builds from the Go standard library alone.
- **No site is named.** Code, tests, comments and documents use `example.com`
  and its relatives, and never a real website. The survey's published data
  carries numbers in place of names for the same reason.
- **Nothing that touches a server harder than a browser does.** The scanner
  asks for what a server hands to every visitor, and no more.
- **Plain words.** Messages and documents are written for someone who runs a
  server and has not read the standards.

A contribution is accepted under the MIT licence, the same as the rest of the
project.
