# Canada Phishing Radar

Phishing Radar looks for domain names that imitate Canadian banks, brokers and the CRA, often
within minutes of their certificate showing up in a Certificate Transparency log. Each name it
flags gets enriched and scored, and the highest-scoring ones are opened in a sandbox. Results go
up on a static site every 15 minutes. I run the whole pipeline on a Jetson Orin Nano Super at
home.

**Live site:** https://phishing-radar.kelvin.cafe

Everything on the site is a _suspected_ lookalike, not a confirmed phishing site. This is a
personal project and isn't affiliated with any bank, broker, regulator or data source it mentions.

## How it works

Most candidates come from CT. A self-hosted certstream-server-go follows a subset of Google's
logs, and a watcher runs every hostname on every new certificate through a lookalike filter for
[18 brands](backend/config/brands.toml). The filter looks for typosquats, homoglyphs (from
Unicode's confusables list), combosquats like `examplebank-login`, the brand used as a subdomain,
TLD swaps and inserted characters. Anything in the Tranco top 100k is skipped. Once an hour the
same filter runs over the URLs reported by OpenPhish, PhishTank, Phishing.Database and Phishunt.
The Ontario Securities Commission's investor warnings are pulled every six hours and used as
evidence later on.

The rest of the pipeline is a set of jobs in one scheduler, most of them on a 15-minute cycle. A
failed job gets logged and retried on the next run, and the other jobs carry on.

```mermaid
flowchart TD
    certs(["CT log hostnames"]) --> filter
    feeds(["feed URLs"]) --> filter
    filter["lookalike filter"] --> candidates[("candidates")]
    candidates --> enrich["RDAP, urlscan.io"]
    candidates --> name["name model<br/>LightGBM + SHAP"]
    name --> queue["capture queue<br/>highest score first"]
    queue --> capture["sandbox capture"]
    capture --> clip["brand matcher<br/>CLIP"]
    enrich & capture & clip --> evidence[("evidence")]
    evidence --> assess["rule-based assessment"]
    evidence --> clustering["clustering"]
    name & assess & clustering --> combined["combined score"]
    combined --> publish[("site JSON")]
```

### The name model

The first score only looks at the string. It's a LightGBM classifier over 19 lexical features
(length, label count, entropy, digits standing in for letters, mixed scripts, fuzzy similarity to
a brand token, phishing keywords like `login` or `verify`, and so on), calibrated with isotonic
regression. SHAP values give the per-name explanation you see on the site.

I trained it on the PhiUSIIL phishing URL dataset, the Tranco list and feed URLs, then fine-tuned
it on reviewed live candidates. On a held-out split of the training data it gets 0.73 PR-AUC, and
its `HIGH` band is right 90% of the time. Live CT names are harder to call from the name alone
than that benchmark suggests, so I don't rank by this score on its own.

### Evidence and the combined score

Every candidate gets an RDAP lookup and a check for existing urlscan.io scans. A rule-based
assessment then goes through that evidence. On the phishing side it looks for a feed report, an
OSC warning, a registration in the 90 days before the name was first seen, a login form using the
brand's name or styling, and forms that post to another domain. On the other side it looks for a
brand-protection registrar, a registration older than a year, or a page that redirects to the
brand's real site. The site shows the result as "Signs of phishing", "Probably legitimate" or
"Unclear", and says which facts were missing.

The combined score is what the site ranks by. It takes the name model's log-odds, clamps them,
and adds a fixed adjustment for each fact the evidence shows, for example +3.0 for a feed report,
+2.5 for a registration under a week old and -7.0 for a brand-protection registrar. I set the
weights by hand in
[`rule_based_score_combiner.py`](backend/src/phishing_radar/scoring/rule_based_score_combiner.py).
The Model page on the site lists them and shows how I checked the thresholds.

### Clustering

Names get linked when they share a value that's rare across the dataset: a certificate, a hosting
IP, a hosting ASN on the same day, a page title, an HTML SHA-256, a perceptual hash of the
screenshot, or a registration pattern. The site draws the result as a network graph.

"Rare" matters a lot here. The first version linked names over untitled pages, parking pages and
pages that redirect to the brand's own site, which tied unrelated domains together. Those values
don't count anymore.

### The brand matcher

This is the only part that looks at the page itself. Each screenshot is embedded twice with CLIP
ViT-B/32 (LAION weights, exported to ONNX): once for the top of the page and once cropped to its
content, so a small login card fills the frame. The embeddings are compared with reference
screenshots of each brand's real pages and of ordinary pages, and a screenshot only matches a
brand when it's clearly closer to that brand than to anything else. In cross-validation it put 6
of 15 known phishing copies on the right brand, none on the wrong brand, and flagged none of 105
ordinary captures. It's conservative, so a page that matches nothing hasn't been cleared.

At first the only references were brand pages and unbranded pages. I later added a separate set
for default pages such as parking pages, web server defaults, bot challenges and Cloudflare's
suspected-phishing interstitial. A screenshot that's very close to one of them gets labelled as
that page, even if its title says something else, like "Redirecting...".

### The sandbox

The sandbox loads `https://<name>/` and nothing else, in a throwaway Playwright container
(read-only filesystem, no capabilities) behind its own VPN tunnel. It doesn't type, click or
submit anything. It records a screenshot, the redirect chain, where forms post, and phishing-kit
markers in the page source, such as calls to a Telegram bot or a Discord webhook, card number or
OTP fields, right-click blocking, obfuscated scripts and automation checks. Each batch has to pass
a network preflight and a browser canary before it runs.

## Stack

| Part           | Built with                                                                                              |
| -------------- | ------------------------------------------------------------------------------------------------------- |
| Pipeline       | Python 3.12, Pydantic, httpx, websockets, uv                                                            |
| Storage        | Append-only Parquet (pyarrow), queried with DuckDB                                                      |
| Name model     | LightGBM, SHAP, isotonic calibration (scikit-learn), rapidfuzz                                          |
| Brand matching | CLIP ViT-B/32 (LAION weights) exported to ONNX, run on onnxruntime                                      |
| Certificates   | certstream-server-go, self-hosted                                                                       |
| Sandbox        | Playwright and headless Chromium, one container per page                                                |
| Website        | Angular 21, PrimeNG 21, Chart.js, zod, Vitest, Playwright, axe                                          |
| Hosting        | Docker Compose on a Jetson, a WireGuard VPN sidecar, Cloudflare R2 (data) and Cloudflare Workers (site) |

## Deployment

Nothing on the internet connects to the Jetson. Every container shares the network namespace of a
WireGuard sidecar with a kill switch, so the tunnel is the only way out, and a preflight has to
pass before anything else starts. The Jetson pushes a redacted copy of the site data to a
Cloudflare R2 bucket. Cloudflare builds the frontend from this repo on every push to `main` and
serves it from a Worker.

```mermaid
flowchart LR
    sources["CT logs, feeds,<br/>RDAP, urlscan.io, OSC"]
    subgraph jetson ["Jetson, outbound only through WireGuard"]
        watcher["cert watcher"]
        pipeline["pipeline"]
        sandbox["sandbox"]
        upload["redacted upload"]
    end
    suspects["suspected sites"]
    bucket[("R2 bucket")]
    repo["this repo"]
    worker["Cloudflare Worker"]
    browser["browser"]

    sources --> watcher & pipeline
    pipeline <--> sandbox
    sandbox -.->|"own tunnel"| suspects
    pipeline --> upload -->|"S3 API"| bucket
    repo -->|"build on push"| worker
    worker -->|"static app"| browser
    bucket -->|"JSON"| browser
```

## Why there's no API

The site is a static Angular build with no backend to call. The pipeline writes plain JSON ahead
of time, the browser downloads it from R2, and all filtering, sorting, search and charting happens
client-side. The upside is that there's no server to run or secure, and it fits in Cloudflare's
free tier. The downsides are that the data can be up to 15 minutes old, the candidate list is a
5 MB file before compression, and you can't query anything that wasn't published.

Some details, if you're used to a frontend calling `/api/...`:

- `manifest.json` lists every file along with the schema version. The Jetson uploads it after
  everything else, so a reader won't see a manifest that points at a file that isn't there yet.
  The site re-reads it once a minute to pick up a new publish.
- `live.json` is the only file that's polled, every 10 seconds while a live view is visible.
- The backend's Pydantic models generate a JSON Schema
  ([`docs/contract/site-data.schema.json`](docs/contract/site-data.schema.json)), the frontend's
  TypeScript types are generated from that, and zod validates every file at runtime. A file that
  fails validation shows "Data unavailable".
- The "is this name on the list?" box hashes your input with SHA-256, the same way candidate ids
  are made, and looks it up locally. What you type never leaves the browser.
- Before uploading, the Jetson strips private details such as the VPN exit and error messages from
  the health file. A scanner then blocks the upload if any file still contains a private network
  address or a credential.

### Browser safety

Suspected domains are only ever displayed defanged (`login[.]examp1ebank[.]test`). They never
become links, image sources or anything else the browser would fetch, and routes use 12-character
candidate ids instead of names. Outbound links go to urlscan.io, regulator warnings, data sources
or this repo, and each kind is checked against its own allow-list. The CSP blocks inline scripts
and `eval`, the font is self-hosted, and there are no CDNs, analytics or remote images.
[`check-safety.mjs`](web/scripts/check-safety.mjs) fails the build on `innerHTML`, iframes,
`eval`, programmatic navigation, or a fetch from anywhere but the data loader.

## Running it

### The website, with demo data

Requires Node 24. The demo dataset in `docs/contract/demo-site-data/` only has fictional brands
and `.test` domains.

```sh
cd web
npm ci
npm run build
npm run serve:dist    # the build and the demo data on http://127.0.0.1:4300
```

For development, run `npm start` alongside it. The dev server on http://localhost:4200 proxies
`/site-data/` to port 4300. To point a build at your own bucket, set the data URL at build time:
`PHISHING_RADAR_DATA_URL=https://your-bucket.example/ npm run build:public`.

### The pipeline

Requires Python 3.12 and [uv](https://docs.astral.sh/uv/).

```sh
cd backend
uv sync
uv run pytest                                        # offline, no network access
uv run phishing-radar --help                         # every job and tool
uv run phishing-radar publish-demo --output ../demo  # write the synthetic demo data
```

Jobs that reach the internet only run inside the VPN container, so the real pipeline runs through
the deployment below.

### On a Jetson

[`deploy/jetson/deploy.sh`](deploy/jetson/deploy.sh) builds the images, creates the secrets,
starts the VPN sidecar and runs the preflight. That checks that the tunnel is up, DNS goes
through it, nothing leaves while it's down, and the LAN and host are unreachable from the
containers. If it passes, the script starts the cert watcher, the pipeline, the site and (when an
R2 token is present) the public upload. If any check fails it stops everything again.
[`deploy/jetson/radar.sh`](deploy/jetson/radar.sh) has the day-to-day commands, such as `status`,
`logs`, `preflight`, `rollback`, `sandbox-on` and `sandbox-off`.

You'll need JetPack 6 with Docker, a WireGuard VPN account (see
[`fetch_relays.py`](deploy/jetson/scripts/fetch_relays.py) for the relays it expects), and about
3 Mbit/s of steady bandwidth for the certificate stream. Brand matching stays off until the CLIP
weights are installed, which
[`download_clip_weights.py`](deploy/jetson/scripts/download_clip_weights.py) and
[`export_clip_model.py`](deploy/jetson/scripts/export_clip_model.py) handle.

### Checks

```sh
cd backend && uv run ruff format --check && uv run ruff check && uv run mypy && uv run pytest
cd sandbox && uv run ruff format --check && uv run ruff check && uv run mypy && uv run pytest
cd web && npm run lint && npm test && npm run build && npm run check:licenses
cd web && npm run e2e    # Playwright on the demo data, for the home-network and public builds
```

mypy runs in strict mode. `web/scripts/run-in-node.sh` and `web/scripts/run-in-playwright.sh`
run the web commands in a pinned, memory-limited container instead of on the host.

## Known limitations

- Brands register their own defensive lookalikes, and those look exactly like phishing by name.
  The assessment marks most of them "Probably legitimate", but not all.
- It only reads a subset of Google's CT logs, since all of them would be about 150 GB a day. A
  lookalike whose certificate only went to other logs gets missed unless a feed reports it.
- A lot of kits cloak against sandboxes and VPN ranges by redirecting to the real site or serving
  a blank page. The sandbox exits through a commercial VPN, so it doesn't see what those kits
  hide.
- Only Canadian financial brands for now. Adding a brand is one entry in `brands.toml`, but the
  filter rules, the reference screenshots and the fine-tuning were all checked against these 18.
- The deploy scripts assume JetPack 6 on aarch64. The pipeline itself is plain Python and the
  site is static files.

## Layout

```text
backend/src/phishing_radar/
  certificates/      the cert stream, sampled names, the live view, backfills
  feeds/             phishing feeds and the URLs they report
  regulators/        securities regulators' warnings
  lookalikes/        the lookalike filter: public suffixes, confusables, brand and phishing words
  evidence/          RDAP and urlscan.io
  captures/          the sandbox queue and its captures
  brand_matching/    CLIP brand matching
  scoring/           the name model, its features and explanations, the combined score
  training/          training and fine-tuning the name model
  assessments/       the rule-based assessment
  campaigns/         clustering on shared values
  site/              builds the files the website reads
  public_site/       the redacted public copy and its upload to R2
  vpn/               the preflight and tunnel checks
  storage/           Parquet and DuckDB
  app/               settings, wiring and the CLI
backend/config/      brands, reference screenshots, reviewed candidates
backend/trained_models/  the LightGBM models
sandbox/             the capture container, its request policy and its preflight
web/                 the Angular site
deploy/jetson/       the compose file, the VPN sidecar, deploy and day-to-day scripts
docs/contract/       the site data's JSON Schema and a synthetic demo dataset
```

Each backend feature has the same layers: `models/` (plain values, no I/O), `interfaces/`, `jobs/`
(which only import those two), and adapters for files, network calls and models.
`backend/tests/architecture/` enforces the import rules.

## License

Made by Kelvin C. ([@KelvinWCH](https://github.com/KelvinWCH)).

[AGPL-3.0](LICENSE). Files bundled from others keep their own licenses: the
[Public Suffix List](https://publicsuffix.org/) (MPL-2.0) and
[Unicode's confusables](https://www.unicode.org/reports/tr39/) (Unicode License v3), both in
`backend/src/phishing_radar/lookalikes/`. The name model was trained on the
[PhiUSIIL Phishing URL dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)
(CC BY 4.0) and the [Tranco list](https://tranco-list.eu/) (Le Pochat et al., NDSS 2019). The
brand matcher uses LAION's
[CLIP ViT-B/32 weights](https://huggingface.co/laion/CLIP-ViT-B-32-laion2B-s34B-b79K) (MIT), which
are downloaded at deploy time and aren't in this repo.
