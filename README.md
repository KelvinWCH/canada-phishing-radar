[![The Phishing Radar site: a map of suspected domains grouped by the brand they copy, and one domain's score with the reasons behind it](docs/banner.png)](https://phishing-radar.kelvin.cafe)

# Canada Phishing Radar

Phishing Radar finds domain names that imitate Canadian banks, brokers and the CRA, often within
minutes of their certificate showing up in a Certificate Transparency log. It reads about 18,000
certificates a minute, scores the lookalikes, opens the highest-scoring ones in a sandbox and
updates the site every 15 minutes. The whole pipeline runs on a laptop at home.

**Live site:** https://phishing-radar.kelvin.cafe

Every name on the site is _suspected_, not confirmed. This is a personal project, not affiliated
with any brand, regulator or data source it mentions. The domain on the right of the picture is
made up.

## [How it works](https://phishing-radar.kelvin.cafe/how-it-works)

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

| Step           | What it does                                                                                                                                                           | Built with                      |
| -------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------- |
| Filter         | Compares every hostname with [18 brands](backend/config/brands.toml): typos, lookalike letters, `examplebank-login`, the brand as a subdomain, another ending          | certstream-server-go, rapidfuzz |
| Name model     | Scores the name alone from 19 features. On held-out names, 90% of its high scores were phishing, and it caught 54% of all phishing                                     | LightGBM, SHAP, scikit-learn    |
| Sandbox        | Loads the page once in a throwaway container behind its own VPN. Saves a screenshot, the redirects, where forms post and traces of phishing kits                       | Playwright, Docker              |
| Brand matcher  | Compares the screenshot with each brand's real pages                                                                                                                   | CLIP ViT-B/32 on ONNX Runtime   |
| Clustering     | Links names that share something rare, such as a certificate, an IP address or a page hash                                                                             | Python                          |
| Combined score | Adds a fixed, [hand-set weight](backend/src/phishing_radar/scoring/rule_based_score_combiner.py) per fact to the name score's log-odds, such as +3.0 for a feed report | Python                          |
| Storage        | Append-only files, queried in place                                                                                                                                    | Parquet, DuckDB                 |
| Website        | Map, search and charts, all in the browser                                                                                                                             | Angular, PrimeNG, Chart.js, zod |

## Deployment

```mermaid
flowchart LR
    sources["CT logs, feeds,<br/>RDAP, urlscan.io, OSC"]
    subgraph home ["Laptop, outbound only through WireGuard"]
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

Nothing on the internet connects to the laptop. Its containers reach out through a WireGuard tunnel
with a kill switch, and a network check has to pass before the pipeline starts.

There is no API. The pipeline writes JSON files to Cloudflare R2, and the browser downloads them and
does the filtering. Pydantic models generate the
[JSON Schema](docs/contract/site-data.schema.json) and the TypeScript types, and zod checks every
file when it loads. Suspected domains are shown defanged (`login[.]examp1ebank[.]test`) and are
never links.

## Running it

The website with demo data, on Node 24. It opens on http://127.0.0.1:4300.

```sh
cd web
npm ci
npm run build
npm run serve:dist
```

The pipeline's tests and commands, on Python 3.12 with [uv](https://docs.astral.sh/uv/):

```sh
cd backend
uv sync
uv run pytest
uv run phishing-radar --help
```

The full pipeline needs a Linux machine with Docker and a Mullvad WireGuard config.
[`deploy.sh`](deploy/jetson/deploy.sh) builds and starts everything, and
[`radar.sh`](deploy/jetson/radar.sh) has the daily commands. The folder is called `jetson` after the
first machine it ran on.

## Known limits

- Brands register lookalikes of their own names. Most get marked "Probably legitimate", but not all.
- It reads some of Google's CT logs. All of them would be about 150 GB a day.
- Some phishing kits show VPN visitors a blank page or the real site, so the sandbox misses them.
- The brand matcher is cautious. A page that matches no brand hasn't been cleared.

## License

Made by Kelvin C. ([@KelvinWCH](https://github.com/KelvinWCH)) under [AGPL-3.0](LICENSE).

Bundled files keep their own licenses: the [Public Suffix List](https://publicsuffix.org/) (MPL-2.0)
and [Unicode's confusables](https://www.unicode.org/reports/tr39/) (Unicode License v3). The name
model was trained on the
[PhiUSIIL dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) (CC BY 4.0)
and the [Tranco list](https://tranco-list.eu/) (Le Pochat et al., NDSS 2019). The brand matcher uses
LAION's [CLIP weights](https://huggingface.co/laion/CLIP-ViT-B-32-laion2B-s34B-b79K) (MIT),
downloaded at deploy time.
