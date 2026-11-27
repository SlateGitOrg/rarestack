# rarestack

[![CI](https://github.com/SlateGitOrg/rarestack/actions/workflows/ci.yml/badge.svg)](https://github.com/SlateGitOrg/rarestack/actions/workflows/ci.yml)

![rarestack](assets/hero.png)

rarestack does least-frequency stacking on autoruns-style persistence listings collected from a whole Windows fleet. It canonicalises per-user paths, version folders, GUIDs, random folder names and host or user names before counting, so ordinary per-host noise collapses into one common key. It never lets canonicalisation touch hashes: when a key's majority hash covers at least 80% of its hosts, every minority hash becomes its own `hash disagreement` finding. Each finding gets a score that is a sum of visible components (fleet rarity, peer-group rarity, signer state, location risk, launch-string features, hash disagreement), with weights in a YAML file. All data in this repository is synthetic.

## The problem

A managed security provider suspects a compromise and collects autoruns listings from 400 Windows endpoints. Least-frequency stacking is the standard way to find an implant that sits on three of them, but raw paths make nearly everything look rare: per-user AppData installs of chat apps, browser version folders, GUID-named tasks, host names in arguments. In the synthetic fleet an unsigned in-house ClickOnce app on 300 hosts and an inventory agent's GUID-named tasks on all 400 hosts each produce a different raw key on every host, and they bury the real findings.

Normalising too aggressively fails the other way. If a path-level merge also merged hashes, a trojanised copy of a vendor updater would disappear into the genuine one. rarestack treats the two as separate questions: keys may merge paths, never hashes.

## How it works

```mermaid
flowchart LR
    A["Per-host autoruns CSVs<br/>(13 columns)"] --> C["Canonicalisation rules<br/>(ordered, each recorded)"]
    B["Asset inventory CSV<br/>(host, department, OS build)"] --> P
    C --> S["Stack by canonical key<br/>(category, location, image, launch)"]
    S --> H["Hash split<br/>(majority hash >= 80%)"]
    S --> P["Peer-group stacking<br/>(rare within department)"]
    H --> R["Scoring<br/>(weights in YAML)"]
    P --> R
    R --> F["Ranked findings<br/>with visible components"]
```

* `rarestack.ingest` reads autorunsc-style CSV (UTF-8 or UTF-16) and the inventory. Disabled entries are not persistence and are skipped.
* `rarestack.canon` applies twelve ordered rules: case folding, profile and system environment variables, `C:\Users\<name>` to `%userprofile%`, drive letters, SIDs, GUIDs, dotted versions, the host's own name, the host's user names, launch-string normalisation (quotes, spacing, `/switch`, encoded PowerShell payloads), ClickOnce-style 8.3 store folders, and random-looking tokens (hex, or mixed letters and digits above an entropy threshold). Each key records which rules fired. Host and user names come from the host's own listing (the file name, the Profile column and `\Users\<name>` paths).
* `rarestack.stack` counts hosts per key `(category, entry location, canonical image path, canonical launch string)` and keeps SHA-256 and signer sub-stacks.
* `rarestack.hashsplit` splits a key when its majority hash covers at least 80% of its hosts. Each minority hash becomes a finding, and those hosts leave the key's own row.
* `rarestack.peer` measures rarity inside each department: zero once at least 3% of a department's hosts carry the key.
* `rarestack.score` sums the weighted components. `rarestack.eval` ranks the planted items; `rarestack.synth` generates the fleet and its ground truth.

## Quick start

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

.venv/bin/rarestack demo                                    # whole pipeline on the synthetic fleet
.venv/bin/rarestack synth data                              # write data/hosts/*.csv, inventory.csv, truth.json
.venv/bin/rarestack stack data/hosts --inventory data/inventory.csv --top 15
.venv/bin/rarestack show data/hosts contoso --inventory data/inventory.csv
.venv/bin/rarestack eval data/hosts --inventory data/inventory.csv --truth data/truth.json
.venv/bin/pytest -q
```

`stack` accepts `--raw` to skip canonicalisation, `--weights FILE` to use your own weights, and `--full-keys` to print whole keys. `show` takes a full key or a unique fragment of one.

## Example output

`rarestack demo` (seed 138: 400 hosts, finance 120, engineering 160, sales 100, IT 20):

```text
synthetic fleet (seed 138): 400 hosts, 46835 autoruns rows
findings: 160 with canonicalisation, 2775 without

planted item             hosts  with canon  without canon
---------------------------------------------------------
run-key-svchost              3           3            307
trojan-updater               2           1              1
encoded-powershell-task      4           4            303
wmi-consumer                 1           2            302
---------------------------------------------------------
planted items in top 10                  4              1
precision@10                          0.40           0.10

top 10 with canonicalisation (components sum to score)
  #  score hosts  fleet   peer signer    loc launch   hash  kind / key
----------------------------------------------------------------------
  1   7.80     2   1.77   0.73   1.50   0.80   0.00   3.00  [hash disagreement] scheduled tasks | %drive%\program files\contoso\update\updater.exe
  2   5.72     1   2.00   0.72   1.50   1.50   0.00   0.00  wmi | %drive%\programdata\wbemcache\hlp.exe
  3   4.86     3   1.63   0.73   1.50   1.00   0.00   0.00  logon | %userprofile%\appdata\roaming\microsoft\<rand>\svchost.exe
  4   4.46     4   1.54   0.59   0.00   0.80   1.54   0.00  scheduled tasks | %drive%\windows\system32\windowspowershell\v1.0\powershel...
  5   3.23    25   0.93   0.00   1.50   0.80   0.00   0.00  scheduled tasks | %drive%\tools\legacybackup\lbackup.exe
  6   3.19    50   0.69   0.00   1.50   1.00   0.00   0.00  logon | %drive%\tools\crmbridge\crmbridge.exe
  7   2.69   300   0.10   0.00   1.50   1.00   0.10   0.00  logon | %userprofile%\appdata\local\apps\2.0\<rand>\<rand>\ledgerlink.exe
  8   2.63    60   0.63   0.00   1.50   0.50   0.00   0.00  services | %drive%\program files\ledgersync\ledgersync.exe
  9   2.54    80   0.54   0.00   1.50   0.50   0.00   0.00  services | %drive%\tools\buildwatch\buildwatch.exe
 10   2.33    15   1.10   0.03   0.70   0.50   0.00   0.00  services | %drive%\program files\tailspin toys\printhelp.exe
```

The planted items are: an unsigned `svchost.exe` in a random `%APPDATA%\Microsoft` folder on 3 hosts, the vendor updater with a different unsigned hash on 2 of its 380 hosts, a scheduled task running `powershell -enc` on 4 hosts, and a WMI consumer on 1 host. Without canonicalisation the first, third and fourth rank in the 300s behind the ClickOnce app, which has a unique key on each of its 300 hosts. The trojanised updater ranks first either way, because its path is identical on every host and only the hash distinguishes it.

`rarestack show contoso --inventory ...` on the same data, abridged:

```text
key:   scheduled tasks | task scheduler | %drive%\program files\contoso\update\updater.exe | %drive%\program files\contoso\update\updater.exe
hosts: 380
departments: engineering=160, finance=120, sales=100
rules fired: casefold, drive-letter

sha-256 sub-stacks:
  c747379ab2c901d4   378 hosts
  9c2aab089df8ab9f     2 hosts
signer sub-stacks:
  Contoso Ltd                      378 hosts
  (unsigned)                         2 hosts

findings:
  rank 1  score 7.80  hash disagreement 9c2aab089df8ab9f  hosts=2
    fleet_rarity=1.77, peer_rarity=0.73, signer=1.50, location=0.80, launch=0.00, hash=3.00
  rank 40  score 0.82  stack  hosts=378
...
```

The key keeps 378 hosts after the two disagreeing hosts are moved into their own finding; the key as a whole is on 380.

## Design decisions

* **Keys never contain hashes.** Canonicalisation only rewrites paths, locations and launch strings, so two binaries at one canonical path always share a key and show up as separate SHA-256 groups. The cost is that a key can look common while hiding a rare binary, which is exactly what the split recovers.
* **An 80% majority rule for hash disagreement.** A key whose top hash covers less than 80% of its hosts (Chrome, Edge and Teams across versions in the synthetic fleet) is treated as a legitimate version spread and not split. A genuinely trojanised binary on a key with fewer common hosts than that would not be flagged; the threshold is `hash_majority` in the weights file. Hosts without a hash count against the majority.
* **Names come from the host's own listing.** User and host placeholders are substituted using names learned per host, with a three-character minimum and word-boundary matching, so a name that collides with an ordinary path word will also be replaced. The property tests use names with digits to avoid that ambiguity; real deployments with such names should expect some over-merging.
* **Heuristic randomness test.** Hex tokens need 2.5 bits of entropy; mixed letter and digit tokens need 2.7 bits and at least three letter/digit switches, which keeps names such as `python312` and `office16` intact. Names like `windows10x64` can still be misjudged as random.
* **Launch features scale with fleet rarity.** The ClickOnce app on 300 hosts launches through `rundll32 dfshim.dll` with an http URL, which would otherwise add the full 2.0 launch weight; scaled by its 0.10 fleet rarity it adds 0.10, so it scores 2.69 and ranks 7th, 1.77 below the lowest planted item. A test pins that margin.
* **Logarithmic fleet rarity plus a separate peer term.** `1 - ln(hosts) / ln(fleet)` keeps a 5-host tool clearly rarer than a 300-host one without making every count above 1 score near zero. The peer term is what keeps a dev tool on 5 of 160 engineers out of the top ten: its fleet rarity is high, its peer rarity is zero.
* **The peer floor is a share, not a count.** Peer rarity is zero once 3% of a department carries the key. In a department of 20 hosts (the 20-host IT group in the synthetic fleet) one host is already 5%, so a key on a single host there gets peer rarity 0.0 and an implant on one admin host earns no peer signal; fleet rarity and the other components still apply.
* **Disabled entries are invisible.** They are read at ingest but dropped before stacking, so a staged but disabled implant never appears as a stack, a finding or in `show`. This keeps dormant defaults out of the counts; enable-on-demand persistence needs a separate check.
* **Hosts missing from the inventory pool as `unknown`.** They are scored for peer rarity as one department with no warning, so a partial inventory makes that group's peer signal meaningless. Complete the inventory first.
* **Encoded PowerShell payloads merge.** Every `-enc` payload of 16 or more characters becomes `<b64>` and quotes are stripped from launch strings, so different payloads or quoting under the same hash and image path share one key. The hash guard cannot see this, because the binary (`powershell.exe`) is the same; encoded payloads are flagged by the launch feature instead.
* **Components, not a model.** The score is a weighted sum rounded to four places, and every row prints its components, so an analyst can disagree with a weight and change it. The synthetic weights are tuned to this fleet; real fleets should be re-tuned.

## Testing

150 tests, all offline: table-driven and per-rule canonicalisation cases, Hypothesis properties (idempotence, invariance under user and host name substitution), hash-split boundary cases, scoring and weights validation, ingest edge cases (UTF-16, missing columns), and the acceptance checks on the seed-138 fleet (ranks with and without canonicalisation, the 300-host ClickOnce key scoring well below every planted item, the 2-host trojan finding, the 378-host genuine updater key, the peer-group dev tool, Teams collapsing to one key on at least 395 hosts, components summing to the score, total and shuffle-stable ranking).

```bash
GITHUB_ACTIONS=true CI=true COLUMNS=80 .venv/bin/python -m pytest -q
.venv/bin/ruff check . && .venv/bin/ruff format --check .
```

## Project layout

```text
src/rarestack/
  models.py      Entry and Inventory dataclasses
  ingest.py      autoruns and inventory CSV reader and writer
  canon.py       ordered canonicalisation rules and key construction
  stack.py       host counting by key, hash and signer sub-stacks
  hashsplit.py   majority-hash rule and hash disagreement groups
  peer.py        department-level rarity
  findings.py    stacks to findings (key rows plus hash disagreements)
  score.py       weights loader, features and scored rows
  weights.yaml   default weights
  pipeline.py    ingest-to-ranking entry point
  evaluation.py  ground-truth ranks and precision@10
  synth.py       seeded fleet generator with planted items
  report.py      text tables
  cli.py         rarestack command
tests/           pytest and Hypothesis suites
```

## License

MIT. See [LICENSE](LICENSE).
