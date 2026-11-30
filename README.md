# delemark

[![Go Reference](https://pkg.go.dev/badge/github.com/go-pa/delemark.svg)](https://pkg.go.dev/github.com/go-pa/delemark)

`delemark` is a tiny Go library that detects and redacts API tokens, cloud
credentials, and other secret material in arbitrary text.

> [!NOTE]
> `delemark` is a fork of Docker's [`portcullis`](https://github.com/docker/portcullis).

```go
import "github.com/go-pa/delemark"

clean := delemark.Redact("Run this with AWS_ACCESS_KEY_ID=AKIARZPUZDIKQEXAMPLE please.")
// → "Run this with AWS_ACCESS_KEY_ID=REDACTED please."

delemark.Contains("not a secret")                           // false
delemark.Contains("AWS_ACCESS_KEY_ID=AKIARZPUZDIKQEXAMPLE") // true
```

## Why

LLM agents, log pipelines, error reporters, and anything else that
echoes user-controlled or tool-produced text back into a third party
need to scrub credentials before they leak. `delemark` is the
extracted, dependency-free core of the redactor used by
[`docker-agent`](https://github.com/docker/docker-agent), built around
two design constraints:

- **Cheap on clean input.** A single Aho–Corasick pass over the input
  yields a bitset of every keyword present, after which each rule's
  keyword check collapses to two `AND` instructions. Most messages
  never pay for a regex.
- **Idempotent.** The default marker `REDACTED` is chosen so it does
  not match any built-in rule; redacting an already-redacted string is
  a no-op, and pipelines that scrub at multiple stages don't amplify.

## Install

```sh
# Library dependency:
go get github.com/go-pa/delemark

# CLI tools:
go install github.com/go-pa/delemark/cmd/delemark@latest
go install github.com/go-pa/delemark/cmd/delemark-scan@latest
```

## CLI Usage

`delemark` reads from standard input (or file arguments) and streams redacted lines directly to standard output:

```sh
# Redact secrets from standard input:
cat server.log | delemark

# Redact secrets and email addresses:
delemark -email < config.env

# Custom replacement placeholder:
delemark -placeholder="***" credentials.json

# Redact credentials only, leaving payment cards, IBANs and US SSNs:
delemark -skip pii < app.log

# Leave out one rule, by its id:
delemark -skip us-ssn < app.log

# List the rule ids and their tags:
delemark -list-rules

# List the tags:
delemark -list-tags

# Live stream monitoring:
tail -f app.log | delemark -email
```

`delemark-scan` runs the same detection over a file or a directory
tree and prints one `path:line:col: value` line per secret:

```sh
delemark-scan -ignore 'vendor/**' -ignore '*_test.go' .

# Look for credentials only, leaving payment cards, IBANs and US SSNs:
delemark-scan -skip pii .
```

`-skip`, `-list-rules` and `-list-tags` work as they do for `delemark`;
`-skip` can also be repeated.

It exits with 0 when nothing was found, 1 when a secret was found and
2 on a usage error or an unreadable file, so it can gate a CI job.
Its output holds the secrets themselves: where logs are kept, discard
it and go by the exit status. Binary files and files over 10 MiB are
skipped unless `-binary` and `-max-size` say otherwise.

## API

The public library interface provides both in-memory scanning and stream processing:

```go
const Marker = "REDACTED"

func Contains(text string) bool                           // detect
func Redact(text string) string                           // scrub
func Find(text string) []Match                            // locate
func RedactWith(text string, opts StreamOptions) string   // deprecated: use New
func Stream(r io.Reader, w io.Writer) error               // stream line-by-line
func StreamWithOptions(r io.Reader, w io.Writer, opts StreamOptions) error // deprecated: use New

// Same as Contains and Find for callers holding a []byte, without copying it.
// Each Match.Value then aliases b: leave b alone while they are in use.
func ContainsBytes(b []byte) bool
func FindBytes(b []byte) []Match

type Match struct {
	Start, End int    // byte offsets into the input
	Value      string // the input between them
}
```

To leave rules out, build a `Redactor` once and use its methods, which
mirror the package-level functions:

```go
r, err := delemark.New(delemark.WithSkip("pii"))
clean := r.Redact(line)

func New(opts ...Option) (*Redactor, error)
func WithSkip(names ...string) Option  // rule ids or tags to leave out
func WithEmail(redact bool) Option     // redact email addresses too
func WithMarker(marker string) Option  // default Marker

func (r *Redactor) Redact(text string) string
func (r *Redactor) Find(text string) []Match
func (r *Redactor) Contains(text string) bool
func (r *Redactor) Stream(reader io.Reader, writer io.Writer) error

func Rules() []Rule   // every rule's ID and Tags, in the order they run
func Tags() []string  // every tag, sorted
```

`New` fails on a name that is neither a rule id nor a tag, so a typo
does not silently leave a rule running. Rule ids follow the gitleaks
ids where there is one. Every rule has at least one tag, and no tag is
also a rule id:

- its vendor's name, such as `github`, `gitlab`, `aws` or `openai`;
- a category, for rules of no one vendor or that share a shape:
  `connection-string`, `webhook`, `crypto-key`, `jwt`,
  `url-credentials`;
- `pii` for payment cards, IBANs and US SSNs. Those are the only rules
  without a keyword, so with `pii` skipped an input without any keyword
  runs no regex at all.
- `false-positive-high` for the US SSN and payment card rules, the
  rules most likely to redact text that is no secret: they match a
  number by its shape alone. The US SSN rule takes most 9-digit
  numbers, such as byte counts, durations in nanoseconds and the
  fractions of RFC 3339 timestamps. The payment card rule takes one in
  ten long numbers with a card's prefix, such as decimal trace ids, and
  columns of numbers split by single spaces.

The package-level functions and a `Redactor`'s methods are safe for
concurrent use. The compiled rule set and its Aho–Corasick automaton
are built once on first call and shared by every `Redactor` and
goroutine.

## What it detects

The built-in catalogue covers ~240 patterns spanning:

- Cloud providers — AWS, GCP service accounts, Azure Storage,
  Azure AD client secrets, DigitalOcean, Yandex,
  Akamai, Cloudflare Origin CA & scannable tokens (`cfk_`, `cfut_`, `cfat_`, `cfast_`),
  Exoscale (IAM API keys & HMAC headers), Divio PAK (`divio_pak_`), Nessus / Tenable.
- Databases & Infra — PostgreSQL (connection URIs, `PGPASSWORD`, `POSTGRES_PASSWORD`, `.pgpass`),
  MongoDB, MySQL, Redis, RabbitMQ (AMQP), HTTP Basic Auth URLs.
- Source forges & CI — GitHub (PAT / OAuth / app / fine-grained /
  refresh), GitLab (full token family incl. `glimt-` /
  `glagent-` / `glsoat-` / routable variants), Bitbucket,
  Docker Hub (PAT / OAT), JFrog (key + reference token), Sonar,
  Buildkite, CircleCI, Harness (`pat.` / `sat.`), Authress.
- LLM / AI providers — OpenAI, Anthropic, DeepSeek, Google (AIza),
  xAI / Grok, Cohere, Groq, Perplexity, Replicate, OpenRouter,
  Hugging Face (user `hf_` + organisation `api_org_`),
  AssemblyAI, Deepgram, NVIDIA NIM (`nvapi-`),
  LangSmith (`lsv2_pt_` / `lsv2_sk_`), Pinecone (`pcsk_`).
- Payment processors — Stripe (secret / restricted /
  webhook), Razorpay, Plaid, Square (`sq0atp-` / `sq0csp-`),
  Braintree.
- Communication & ops — Slack (legacy, rotating, webhooks,
  workflow webhooks), Discord (bot & webhook), Telegram, Twilio,
  SendGrid, Mailgun, Mailchimp, Sendinblue, Microsoft Teams
  webhooks, PubNub (publish + subscribe), Tines / Zapier webhooks.
- SaaS & developer tools — Figma, Contentful, HubSpot, LaunchDarkly
  (incl. `sdk-` keys), Doppler (full family), 1Password, Vercel,
  Netlify, Render, Notion, Linear, Trello, ClickUp, Okta, ngrok,
  Cisco Meraki, SettleMint, Fly.io macaroons, Heroku v1/v2,
  OpenShift `sha256~` tokens, Voiceflow, Deno Deploy, Bitbucket
  app passwords (`ATBB`), CircleCI v2 (`CCIPAT_`), Endor Labs,
  Rootly, Sourcegraph Cody, Stripe payment-intent client secrets,
  Nightfall DLP, Ramp, Octopus Deploy, Stytch.
- Infra, web3, databases & PII — HashiCorp Vault (service / batch /
  recovery), Terraform Cloud, Tailscale, PlanetScale, Supabase,
  MongoDB / Postgres / MySQL / Redis / AMQP connection-string
  passwords, Sidekiq Pro/Enterprise gem-server URLs,
  Alchemy / Etherscan / Moralis (web3), payment cards (Luhn-checked),
  IBANs (mod-97-checked), US SSNs, Logz.io, PEM private keys, JWTs,
  and more.

Connection-string rules (MongoDB, Postgres, MySQL, Redis, AMQP, Azure
Storage) redact only the password / key span so log readers can still
tell which host or account was being addressed.

## Development

Common development commands:

```sh
go test ./...                                   # run unit tests
go test -race ./...                             # run tests with race detector
go test -bench=. -benchmem -run=^$ ./...        # run benchmarks
golangci-lint run                               # run linters
golangci-lint fmt                               # format Go source files
go mod tidy                                     # tidy module dependencies
```

The linter configuration lives in [`.golangci.yml`](./.golangci.yml).
The matching CI workflow runs lint + race-enabled tests using the
Go version specified in go.mod (Go 1.27.4) on every PR
— see [`.github/workflows/ci.yml`](./.github/workflows/ci.yml).

## Performance

An input with none of the rules' keywords and none of the shapes the
PII rules start from (nine or more digits in a row, single dashes or
spaces aside, or two letters right before two digits) never reaches a
regex and, once the rule set is built, allocates nothing. Its cost is
that of scanning the bytes for keywords (Aho–Corasick), then for
those shapes. Otherwise only the rules whose keyword or shape is
present run their regex.

On an AMD Ryzen 9 9950X3D scrubbing a 9000-byte clean payload and a
secret-bearing 1.5 KB payload:

```
BenchmarkAhoScanCleanInput-32        382039      3105 ns/op  2898.29 MB/s     0 B/op    0 allocs/op
BenchmarkAhoScanWithKeyword-32      1690124       710.6 ns/op 2202.48 MB/s     0 B/op    0 allocs/op
BenchmarkRedactCleanInput-32         224718      5463 ns/op                    0 B/op    0 allocs/op
BenchmarkContainsCleanInput-32       215461      5321 ns/op                    0 B/op    0 allocs/op
BenchmarkRedactWithSecret-32         472534      2352 ns/op                 1715 B/op    7 allocs/op
BenchmarkContainsWithSecret-32       752470      1546 ns/op                  129 B/op    5 allocs/op
```

`Contains` returns on the first rule that matches, so on a
secret-bearing input it usually skips the shape scan and the rest of
the catalogue. `Redact` has to visit every rule, and allocates for
the matches it finds and the redacted copy.

## Provenance

The default ruleset is derived from the MIT-licensed
[`github.com/docker/mcp-gateway/pkg/secretsscan`](https://github.com/docker/mcp-gateway)
package, which adapted it from
[`github.com/aquasecurity/trivy/pkg/fanal/secret`](https://github.com/aquasecurity/trivy),
extended with additional patterns for modern AI providers, payment
processors, and infrastructure tokens.

## License

Apache-2.0. See [LICENSE](./LICENSE).
