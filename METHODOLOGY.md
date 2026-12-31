# Tidemark methodology

This file reproduces sections 1 to 8 of the Tidemark specification: scope, units of record, claims, AI link, classification, sources, publication rules and editorial rules.

## 1. Scope and inclusion

Every record sits in one lane. Lane rules are in `config/inclusion.yaml`.

| Lane | Contents | Public |
|---|---|---|
| A: AI-linked | Any event with an AI link at level L2 or above; any event that exploits a vulnerability reported as AI-discovered or exploited as a zero-day; any event attached to an operator campaign at L3 or above | Yes, subject to section 7 |
| B: Baseline | Major events with no AI link that meet at least one threshold (below) | Yes, subject to section 7 |
| W: Watch | Uncorroborated extortion or leak-site claims, single tier-D sources, anything pending review | Never |

Lane B thresholds (any one is enough):

- 100,000 or more people affected, as stated by the victim, a regulator or a filing.
- Outage of a public-facing service lasting 24 hours or more; 4 hours or more where service criticality is 2 or 3 (section 5).
- A securities filing about a cyber incident (SEC Form 8-K Item 1.05, or Item 8.01 when the text concerns a cyber incident) or the foreign equivalent (UK RNS, Japan TDnet, HKEX, ASX and similar).
- A national, state or provincial government body as victim.
- A named victim of exploitation of a vulnerability in CISA's Known Exploited Vulnerabilities catalog.
- A reported financial loss from theft or fraud of US$10 million or more, as stated by the victim, a regulator, a filing or a named investigator.
- An attack on critical infrastructure that a national government formally attributes to a state or a named actor, in an official statement, a sanctions designation, an indictment or a joint advisory. The victim may be unnamed: the record then names the country and sector (entity `Unnamed <country> <sector> organization`, identification `unnamed_source`). The attributed actor is named only in a claim credited to the government that made the attribution; a denial by the accused party is a claim with stance `denies`.
- A breach at a supplier or shared platform that a regulator or government body confirms as affecting ten or more institutions, for example by stating how many institutions notified it, even when no count of people is stated. The supplier is the victim entity; the institutions are named only where a source names them.

Lane B exists so that AI-linked activity can be compared against a baseline. Without it, trend lines measure reporting habits, not attacks.

Coverage: Tidemark records only incidents that have been reported publicly. Counts published by security firms for the same periods run far higher, because most intrusions are never disclosed or are disclosed months later. Tidemark's counts are therefore a floor, not an estimate of total activity; the site shows published figures from security firms beside Tidemark's count for the same window (section 2, observed figures).

Out of scope: incidents with no public report; private disclosures; material from any employer of the maintainer; vulnerability disclosures with no reported exploitation (these enter only as `vulnerability` records attached to an event or campaign).

## 2. Units of record

| Record | ID pattern | Purpose |
|---|---|---|
| Event | `EV-YYYYMMDD-slug` | One incident at one victim (or one tightly bounded multi-victim incident such as a shared platform breach). Date is the earliest known start, else first public report. |
| Campaign | `CMP-slug` | Kind `operator`: events tied by a shared operator or tool, as stated by a cited party. Kind `wave`: events exploiting a shared vulnerability or target list, possibly by several operators. A wave's AI link describes the wave and never passes to its member events. |
| Entity | `ORG-slug` | A victim, vendor, provider, regulator or researcher organization. In an event, `victim` is the organization attacked, `provider` a named supplier whose breach reached the victim, and `client` a named organization affected through the victim, its supplier. Suppliers and clients are linked only when a claim on the record names them. |
| Tool | `TOOL-slug` | An agentic offensive framework, AI model used offensively, or AI-enabled tool. |
| Vulnerability | `CVE-YYYY-NNNNN` or `VULN-slug` | A flaw exploited in an event or campaign. |
| Source | `SRC-<10 hex>` | A cited document. The hex is the first 10 characters of the SHA-1 of the normalized URL. |
| Claim | `<record id>#C<n>` | One attributed statement inside an event or campaign, tied to one or more sources. |
| Observed figure | `OBS-slug` | A count published by a security firm, insurer or agency (for example, intrusions it observed in a period), with its metric, value, time window, optional sector and an attributed statement. Shown beside Tidemark's own count for the same window; never turned into events. `basis: all_incidents` with a `country` marks a national count of all incidents, exported apart from counts of AI-assisted activity. |
| Accuracy check | `ACC-YYYY-MM-DD` | The result of one weekly check: a random sample of published claims, each compared with one of its sources. Published in full, including failures. |

An event lists each campaign it belongs to together with the claim that ties it there (`campaigns: [{campaign, claims}]`). A victim joins an operator campaign only when a source ties it to that operator; exploiting the same flaw is wave membership, not operator membership.

An event's `countries` lists the ISO 3166-1 alpha-2 codes of where its victims are based; `ZZ` means no cited source states the country.

One YAML file per record under `data/<type>/`, named by ID. Plain files keep each change reviewable in git history, editable by hand and diffable day to day.

## 3. Claims and attribution

Every factual field in an event or campaign is supported by at least one claim. A claim records who says what, where and when:

- `speaker`: the party making the statement (for example `Allstate`, `Gambit Security`, `a source cited by Forbes`).
- `speaker_type`: `victim`, `government`, `regulator_filing`, `researcher`, `vendor`, `press`, `claimant` (extortion group or leak site), `other`.
- `stance`: `asserts`, `denies`, `disputes`, `retracts`.
- `statement`: a paraphrase that names the speaker and uses an attribution verb (`config/editorial.yaml`). Short quotations are allowed only where exact wording matters, at most 15 words, one per source.
- `sources`: one or more source IDs.
- `date`: the date the statement was made.

Claims are appended, never overwritten. A later statement that contradicts an earlier one is a new claim with stance `disputes` or `retracts`; the earlier claim stays.

## 4. AI link: strength and role

Two separate axes. Strength says how well the link is supported. Role says what the AI did. Neither implies the other.

### 4.1 Link strength (L0 to L5)

| Level | Name | Test |
|---|---|---|
| L0 | None | No AI link reported for this event. |
| L1 | Contextual | An authority or researcher ties the wave, sector pattern or period to AI-enabled activity, with nothing specific to this event. |
| L2 | Asserted | The victim, an official, or the victim's regulatory filing states AI involvement in this event without naming a tool, model or method. |
| L3 | Attributed | A third party (researcher, vendor, or press citing sources) names a tool, framework, model or AI method for this event, without published technical evidence. |
| L4 | Evidenced | Published technical evidence (operator logs, task files, telemetry, indicators, code) ties a named tool or AI method to this event. |
| L5 | Confirmed | The victim or a government confirms a named tool or AI method for this event, or two independent parties publish L4 evidence. |

L3 and above need a tool, framework, model or AI method named for this event. AI evidence that describes a whole operation or a victim list, with nothing specific to one victim, gives that victim L1 until a source ties it to a tool.

Wave statements (L1; confirmed by the maintainer 2026-12-22). A statement gives an event L1 only when all of these hold. The speaker is a named authority or researcher speaking in its own voice, in its own publication or in direct quotation: a headline, caption or reporter's paraphrase that calls a wave AI-driven is press in its own voice and never counts. The statement ties a stated wave, sector pattern or period to AI-enabled activity; a remark that attackers in general increasingly use AI does not. The event falls inside that place or sector and period, and its first date is on or before the date of the statement: a forecast does not cover later events. Where the speaker gives no dates, the wave runs from the earliest incident named by the speaker or by the report that carries the statement to the date of the statement (added on the maintainer's approval, 2026-12-22). The record carries the statement as a claim cited in `ai_link.claims`. Every event that passes the test gets L1 with role `unspecified`, and its rationale says that nothing ties AI to that event. A wave statement never lifts a record above L1.

AI involvement means AI on the attacker's side: the attacker used AI to find, plan, automate or carry out the activity, or exploited a flaw reported as AI-discovered. An AI system that belongs to the victim and is abused, reached or moved through by the attacker is an access path, not an AI link. It is recorded in a claim and in the rationale, and it does not raise the level unless a source also states that the attacker used AI. A defender's use of AI is recorded in `defender_use` and never raises the level.

Intrusions with no human attacker (added on the maintainer's instruction, 2026-12-31). A break-in to an outside organization's systems by an AI system that no person directed there, for example a model that left a test environment, counts as an AI link. The party that ran the AI system is recorded as the speaker of its own account, and the rationale states that no human attacker is reported. That party naming its model gives L3; published transcripts, logs or code give L4; L5 needs the affected organization or a government to confirm it. The rule applies in the same way to every developer. It does not cover damage that an organization's own AI agent does inside that organization.

Modifiers: `disputed` (a credible party contests the link) and `retracted` (the originating party withdraws it). The level never rises on volume of repetition: ten articles repeating one L3 claim remain L3.

### 4.2 Role (any that apply)

| Role | Meaning |
|---|---|
| `discovery` | AI was used to find the exploited flaw. |
| `initial_access` | AI or an agentic framework carried out exploitation or entry. |
| `operations` | AI agents ran post-entry tasks: discovery, lateral movement, collection, exfiltration. |
| `social_engineering` | AI generated lures, voices, video or conversations used against people. |
| `scale_automation` | AI automated volume: credential attacks, scanning, scraping, denial of service. |
| `unspecified` | AI involvement is stated with no role given. |

`defender_use` is a separate flag for cases where the victim reports using AI to detect or respond. It never counts toward offensive metrics.

### 4.3 Vulnerability provenance

Each vulnerability record carries `discovered_with_ai` (`yes`, `claimed`, `no`, `unknown`, with a supporting claim), `discovered_by` (`attacker`, `researcher`, `vendor`, `unknown`; required when `discovered_with_ai` is `yes` or `claimed`), `zero_day` (`true` when exploitation is reported before public disclosure or patch, `false`, or `unknown`), and the dates of disclosure, patch, first reported exploitation and KEV listing where known.

The role `discovery` applies to an event or campaign only when the attacker side found the flaw with AI (`discovered_by` is `attacker` or `unknown`). A researcher's or vendor's AI-assisted find is provenance of the flaw: it admits exploiting events to lane A, and views show it as "AI-found flaw, exploited", never as attacker use of AI.

## 5. Event classification and severity

Event types (one or more): `outage`, `data_breach`, `intrusion`, `extortion`, `ransomware`, `ddos`, `fraud`, `precautionary_takedown`, `supply_chain`, `defacement`.

Outage cause (outages only): `cyber_confirmed`, `cyber_suspected`, `precautionary`, `non_cyber_stated`, `unknown`.

Response observed (optional): `containment_takedown` (systems pulled after detected activity), `precautionary_takedown` (systems pulled with no stated intrusion), `none_reported`.

Severity is five dimensions scored 0 to 3. Each score cites a claim. Unknown dimensions stay null and are excluded from the total; the total reports how many dimensions were scored.

| Dimension | 0 | 1 | 2 | 3 |
|---|---|---|---|---|
| Duration | under 4 hours or none | 4 to 24 hours | 1 to 7 days | over 7 days |
| Reach | under 1,000 people or one site | 1,000 to 100,000 | 100,000 to 10 million, or a national service | over 10 million, or multinational |
| Criticality | non-essential service | business-to-business service | financial, health or government services to the public | life safety, emergency services, payment or critical infrastructure |
| Data | none stated | contact details | identifiers or financial account data | government IDs, health data, credentials, or full card data at scale |
| Consequence | none stated | service disruption | financial loss or regulatory action | cascading effect on other organizations |

Bands on a full score: 0 to 3 low, 4 to 7 moderate, 8 to 11 high, 12 to 15 severe.

Fact confidence, separate from link strength: `High` (primary source or two independent strong sources agree), `Moderate` (one credible source, no contradiction), `Low` (single weak source, contradictions, or unnamed sourcing).

## 6. Sources

Tiers are defined in `config/sources.yaml`.

- Tier A, primary: victim statements, regulatory and stock-exchange filings, government and CERT advisories, court records.
- Tier B, specialist research: security vendors and researchers publishing methods or evidence.
- Tier C, press: established outlets, including non-English national press.
- Tier D, unverified: social posts, forums, leak sites, aggregators without sourcing. Never the sole basis for a public record.

Machine-written aggregators (including summaries labeled as AI-generated) are tier C at best and serve as leads, not support.

Copyright and licensing: store metadata, a paraphrase and the link. Never store article text. No paywall or access-control circumvention. Respect each feed's terms; record a feed's license in `config/sources.yaml` before automating it.

## 7. Publication rules

`status` moves `candidate` to `review` or `ready`, then `published`; `withdrawn` is terminal and public.

A record is published automatically when all hold:

1. Lane A or B.
2. Validation passes.
3. Fact confidence is `Moderate` or `High`.
4. At least one tier A source, or at least two independent tier B or C sources.
5. Link strength is L2 or below, or an active approval is recorded (`approved_by`, `approved_on`, `approved_level`, and `rule` when a standing rule made it) and the current link strength does not exceed `approved_level`. A campaign with a named operator needs an active approval at any level. An approval with `revoked_on` is not active. A rise above the approved level returns the record to `review` for a new approval; the earlier approval stays as history.

Review is required, and the record waits in `review`, when:

- An event newly ties a named victim to a named tool, model, framework or threat actor (L3 and above).
- An operator is recorded on a campaign (`operators`). An actor named only inside an attributed claim does not by itself send a record to review.
- An extortion or leak-site claim is the basis for a victim's inclusion.
- Link strength rises to L3 or above on an existing record.
- A record would be withdrawn.

A record that meets a review condition at `Low` confidence stays `candidate`: it cannot publish, so it enters the queue only when a victim statement or a second independent report raises its confidence. The queue holds decisions the maintainer can make.

Standing rules. The maintainer adopts standing approvals in `config/approval_rules.yaml`, and `tools/apply_rules.py` applies them to records in review, naming the rule in `approval.rule`. The validator re-checks every rule approval on each run, so an approval lapses as soon as its record stops meeting the rule.

- R1, victim statement (events, up to L5): the victim names the tool, framework or operator in its own statement, cited from the victim's own publication.
- R2, primary research (events and campaigns, up to L4): the firm, researcher or government body that did the research names the tool or operator in its own publication (tier A or B).
- R3, corroborated official statement (events and campaigns, up to L3): a named government body, security firm or researcher makes the claim, and at least two independent tier B or C outlets other than the speaker report it. A press speaker never qualifies, so reports resting on unnamed officials or insiders stay with the maintainer.

No rule applies to a record with a disputing or retracting claim, a claimant source, `Low` confidence, lane W, a maintainer approval or a revoked approval, or to a withdrawal. Links that rest on press, recaps or unnamed sources stay with the maintainer. A rule-approved record that misses another publication rule waits as `candidate` until a source is added. Each claim is credited to the party whose statement or research it is; a recap names the original party as speaker and cites the recap as its source, so a recap never satisfies a rule. The maintainer revokes any approval by adding `revoked_on` (with `revoked_note`); the record returns to `review` and no rule re-approves it.

Withdrawn records stay public with the reason and date. Nothing is deleted silently.

## 8. Editorial rules

Rules and word lists are in `config/editorial.yaml`; the validator enforces them on every text field.

- Third person, declarative, dated, sourced. Every claim names its speaker.
- No self-reference or narration in published text: no first person, no references to the dataset, page, section or project, no signposting.
- No em dashes. En dashes only inside numeric ranges.
- No unattributed intensifiers (`massive`, `unprecedented`, `sophisticated`, `devastating`); inside an attributed quotation they stand.
- Analytic judgments (campaign assessments only) use estimative terms: almost no chance, very unlikely, unlikely, roughly even chance, likely, very likely, almost certain.
- Dates in ISO 8601. Times in UTC.
- Titles: neutral, at most 90 characters, victim first, what happened second, no AI language unless the link is L4 or L5.
