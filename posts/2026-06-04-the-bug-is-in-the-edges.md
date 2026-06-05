# The Bug Is in the Edges
### What the TanStack GitHub Actions supply-chain attack teaches about trust boundaries
![[2026-06-04-the-bug-is-in-the-edges-assets/thumbnail.png]]

A lecturer of mine once made a point I have never been able to shake: that security does not live *inside* individual technologies, but in the small gaps *between* them. That idea has stayed with me ever since — and it is a big part of why I was drawn to security in the first place.

Over time I have come to believe something else that follows naturally from it: that anyone working in security has to understand at least the basics of *every* field. Danger rarely sits out in the open at the heart of a single domain. More often it is born where different technologies — and different lines of responsibility — meet. That is exactly why knowing one specialty deeply is not enough.

CVE-2026-45321 is about as vivid a real-world demonstration of that idea as I have come across. It is a critical-rated supply-chain attack that abused GitHub Actions — and what makes it interesting is that not one of the systems involved was broken, and not a single line of vulnerable code was written anywhere. And yet, a major npm ecosystem was compromised anyway, because the danger was sitting in the gaps between three systems that each worked exactly as designed.

So what I want to write about is less the incident itself than the lessons it brings into view; the incident is only the worked example. Follow it closely and you will see a few ideas quietly begin to connect on their own.

## The stakes

It started as housekeeping. One morning in May 2026, a new contributor opened a pull request against TanStack Router titled *"WIP: simplify history build."* By that evening, **84 malicious versions across 42 `@tanstack/*` packages** were live on npm — published by TanStack's own release pipeline, authenticated as TanStack itself, and carrying valid cryptographic build provenance that vouched for them as genuine. In between those two moments, nobody wrote a single line of vulnerable code.

Because those packages were a self-propagating worm — the strain threat-intelligence teams nicknamed **"Mini Shai-Hulud"** — the blast radius did not stop at TanStack. The campaign went on to hit packages from Mistral AI, UiPath, Guardrails AI, OpenSearch and others, reportedly more than 170 across the npm and PyPI registries. And it reached real downstream consumers: OpenAI disclosed that two employee devices were compromised through poisoned dependencies, prompting it to rotate credentials across the affected internal repositories and ship a security-certificate update that forced every user of its macOS apps to upgrade (OpenAI said it found no impact to customer data or production systems).

GitHub, acting as the CVE Numbering Authority, rated it **critical — 9.6** — and assigned **CVE-2026-45321** (the canonical record lives at NVD). A pull request that read as routine maintenance ended in a critical CVE, an emergency npm takedown, and an OpenAI incident response — without a single faulty line of source code anywhere in the chain.

That is also why the incident is worth a security engineer's attention beyond the headline. CI/CD is a relatively young, under-defended attack surface — most teams still treat their build pipeline as trusted internal plumbing rather than production-facing attack surface — and this sits in a sharp surge of supply-chain attacks. Two of the three techniques chained here were only publicly disclosed in 2024 and 2025; one of them was reused, almost verbatim, from a 2025 compromise. This is a clear marker of where offensive attention is heading.

## The chain, once: execution → state → identity

Here is the whole attack as a single data flow. Each labelled edge is a *handoff* — the point where one boundary's output becomes the next boundary's trusted input. Keep an eye on those edges.
![[2026-06-04-the-bug-is-in-the-edges-assets/attack-chain.png]]
### Execution: from a fork pull request to code on a trusted runner

A pull request from a fork is supposed to be the *least* trusted thing GitHub Actions handles — read-only token, no secrets, because fork code is untrusted by default. TanStack's benchmark workflow ran on `pull_request_target`, a trigger that deliberately inverts that default so automation can write back to a PR (to label it, to post a benchmark comment). The catch is that `pull_request_target` grants a privileged context — a write token plus secrets — on the understanding that the workflow will treat the PR as inert *data* and never actually run it. This workflow then did the one thing that context's safety depends on never doing: it checked out the fork's PR code and built it.

```yaml
on:
  pull_request_target:                      # privileged: write token + secrets
    paths: ['packages/**', 'benchmarks/**']
jobs:
  benchmark-pr:
    steps:
      - uses: actions/checkout@v6.0.2
        with:
          ref: refs/pull/${{ github.event.pull_request.number }}/merge   # the fork's code
      - run: pnpm nx run @benchmarks/bundle-size:build                    # ...gets built and run
```

This is the textbook "pwn request," and the instructive part is that the maintainer was *not* careless. The author had attempted a trust split — keeping the build job separate and intending it to run "untrusted with read-only permissions." But that mitigation leans on the workflow's `permissions:` block, and `permissions:` does not gate cache writes: the cache save uses a runner-internal token, not the workflow's `GITHUB_TOKEN`. Scoping the job's permissions constrained what it could do to the repository, but not what it could do to the cache — which is exactly what the next stage needed. And one tempting assumption is worth pre-empting: `pull_request_target` *bypasses* GitHub's first-time-contributor approval gate, so this was never held back by a human clicking "approve." It auto-ran the moment the PR was opened.

*Seam-flag:* untrusted fork code is now executing on a privileged runner — and nobody broke in. The door was held open by design. (Hold that thought.)
![[2026-06-04-the-bug-is-in-the-edges-assets/trust-boundary.png]]

### State: from a one-time foothold to a persistent, cross-run weapon

A foothold inside one PR build is useless on its own; the runner is ephemeral and vanishes when the job ends. The payload's job was to plant something that would *outlive* its own run. It wrote into the build cache under the exact key the legitimate release workflow would later compute — `Linux-pnpm-store-${hashFiles('**/pnpm-lock.yaml')}` — and `actions/cache`'s in-run save persisted that poisoned, roughly gigabyte-sized entry. The lockfile-hash key is not decoration: it is the *address* that guarantees the release job restores *this* tarball and not some other.

The crux is *which scope* it landed in. A plain `pull_request` run would have written to an isolated, per-PR cache scope — restorable only by re-runs of that same PR, a dead end. But because the workflow ran on `pull_request_target`, it executed in the **base repository's** cache scope, so the entry was written under `refs/heads/main` — precisely where the production release workflow looks. The restore side is then blind by design: cache key and version are set client-side and aren't validated server-side (only the branch is server-enforced), and `actions/cache` extracts the archive by overwriting files on disk without checking that the contents match. A matching key simply hands the privileged reader whatever the writer put there.

None of this is a TanStack bug. It is the cache-poisoning class Adnan Khan documented in 2024, whose own verdict on the whole maneuver was that *"it's all working as intended."* (GitHub removed *post-job* cache writes in early 2025, so poisoning now has to happen in-build — which is exactly the in-run save used here.) And the poisoning is patient: the weapon was planted in the late-morning benchmark build and did not fire until an unrelated, fully legitimate release run reached for it that evening, hours later. The pull request that planted it was force-pushed to a zero-file no-op, closed, and its branch deleted — the malicious diff gone, the cache entry under `refs/heads/main` still sitting there, addressed and waiting.

*Seam-flag:* the privileged reader trusts, completely and by design, whatever the untrusted writer left behind in the shared store.

### Identity: from a poisoned build to publishing as TanStack

The release workflow legitimately declares `id-token: write` — it needs a short-lived OIDC token for npm's trusted-publishing flow. Nothing about that is wrong; it is the modern "no static secret" setup OIDC is *meant* to encourage. The break is not in the configuration but in *who* gets to use the token once it exists. When the release job restored the poisoned cache, attacker-controlled binaries were now running on a *trusted* runner — and they lifted the OIDC token the runner had minted in memory for that job (the runner-process-memory technique the post-mortem says was reused *verbatim* from the 2025 tj-actions/changed-files compromise) and used it to authenticate **directly to the npm registry** as the real TanStack release identity.

Tellingly, the publish did **not** come from the workflow's own "Publish Packages" step. That step was *skipped because the tests failed* — yet the packages published anyway, in the same window, because the malware minted and used the `id-token` itself during the run. This is the strategic shift made concrete: the secret was never *at rest* to be stolen, because OIDC had removed it — but the token still had to *materialize on the runner to be used*, and that in-use moment is exactly where an attacker with code execution sits. The token is a bearer token whose claims are validated *at issuance, not per use*, so malware running inside the legitimate release run already satisfied everything npm checks. Its short lifetime bought nothing: ephemerality limits replay long after the fact, not abuse during the run — and the attacker was inside the run.

So the packages went out signed as TanStack, and — the sharpest detail — they carried **valid SLSA Build Level 3 provenance**. The supply chain's flagship integrity attestation actively vouched for the malware, because the packages really were built and signed inside TanStack's genuine release pipeline.

*Seam-flag:* every individual claim npm verifies is *true*. The only thing that is false is the thing npm *infers* from those true claims — that this is a genuine TanStack release.

## A footgun, fairly

Before pulling out the lesson, it is worth sitting with the question the chain provokes: if every component worked as designed, where does the responsibility sit? I want to answer that carefully, because I love GitHub. Actions is a genuinely well-built system, and getting curious about exactly this kind of incident is a big part of what pulled me deeper into security in the first place. So none of what follows is a takedown — it is a note about one sharp edge on an otherwise excellent tool.

`pull_request_target` is best understood as a **footgun** — a hazard, not a bug and not pure innocence either. It works exactly as specified; its safe-use contract is simply *implicit*, and easy to violate at the boundary. Its intended use — labelling and commenting on fork PRs — does not require checking out or building the PR's code. TanStack added the checkout-and-build, and that is the nameable misstep, so the *proximate* fix lives with the maintainer: the trigger-level two-stage split I describe below makes this "pretty secure," never perfect (security never is), because even then the privileged stage has to treat the build output as inert data and never execute it.

But I'm slow to pin it on the maintainer, because the safe pattern wasn't well documented at the time and the design itself makes the unsafe path inviting. Look at how much `pull_request_target` quietly relaxes: the safe defaults for a fork PR are three — read-only token, no secrets, and newcomer approval — and this one trigger loosens all three at once. There's a real design tension in that: GitHub built the first-time-contributor approval gate for precisely this class of threat, and `pull_request_target` runs ahead of it. The hazard is also well disguised — `eval` *looks* dangerous, but building a PR looks utterly routine, so users don't think to warn themselves.

The fair way to hold all of that, I think, is as *shared* responsibility with a design lesson attached, rather than a verdict against anyone. A tool is safest when its safe path is also its obvious path, and for a while this one's wasn't — partly because Actions was new enough that the danger hadn't yet become common knowledge. The encouraging half of the story is that this is closeable, and largely being closed: the pattern is far better understood across the community now, and GitHub's own guidance and warnings around `pull_request_target` have sharpened a great deal since. The takeaway isn't to assign fault; it's that *safe-by-default is a property of the seam* between a tool and the person wielding it — which is exactly the theme the next section turns on.

## The lens: three ideas the incident teaches

Now the three ideas. They are one idea seen from three angles.

### 1. Security lives in the seams

Read node by node, nothing in this chain is a vulnerability — and yet the chain is devastating. The post-mortem states it most cleanly: *"Three vulnerabilities chained together. Each is necessary for the attack; none alone is sufficient."* The bug is not in any of the three boxes. It is in the **edges** between them.

And the reason the edges compose into an attack is exact: **each boundary's trust assumption is precisely the output the previous boundary's failure produces.** The cache trusts that its writers are scope-confined; the execution failure hands it an untrusted writer in the base-repo scope. The identity boundary trusts that only the workflow's own code runs in the job holding `id-token: write`; the cache failure plants attacker code in exactly that job. npm trusts that a token issued to the release workflow on `main` means a genuine release; the identity failure makes that inference false while every checked claim stays true. The attacker never breaks a boundary head-on — they arrive at each one carrying the trusted output of the one before. That is why "none alone is sufficient" is literally true: each link is a dead end in isolation, and the chain works only because each link supplies the precondition the next was missing.

### 2. Shared mutable state across a trust boundary is a weapon

This is the idea I care about most, because it is the most underappreciated and the most transferable — and because I had seen its shape before, well outside CI/CD.

Compare it to the bugs a security class actually drills. A buffer overflow is a **node bug**: one component is *defective* — a missing bounds check — which is exactly why a fuzzer, AddressSanitizer, a stack canary, or a static analyzer *can* catch it. The cache attack is the opposite. Nothing is malformed; no component is defective. The payload writes a *valid* cache entry, and the release job restores it *exactly as designed*. The danger lives entirely in the **trust relationship** between two well-behaved parties sharing a store: an untrusted writer and a privileged reader, pointed at the same cache scope. It is an **edge bug** where the medium is shared *on purpose* and everyone behaves correctly.

The reason I trust this as its own idea, rather than the seams point from a moment ago wearing different clothes, is that I recognised the pattern from somewhere else entirely: shared memory as an operating-systems security concern. The same shape recurs in shared `/tmp` directories, in time-of-check-to-time-of-use races, in this build cache. That cross-domain familiarity is the whole point — it is a *general* hazard, which makes it a gift for anyone learning security: learn it here and you can spot it in three other places. The mechanism that *creates* the trust gap in this case — the rule that the trigger decides a job's privilege context, which is what puts the untrusted writer and the privileged reader in the same scope — rides along as support, not as the headline. The headline is the four words: *across a trust boundary*.

### 3. Static tooling is structurally blind here

Now the punchline the whole chain has been building toward. A static analyzer that read every line of TanStack's source would have found nothing — because there *was* nothing in the source to find. The malice lived in workflow configuration, in shared cache state, and in an OIDC token in process memory, none of which a source scanner reads. The dependency tree was clean, so an SBOM showed nothing unusual. And the published packages carried valid SLSA-L3 provenance, so the supply chain's integrity tool actively *vouched* for them — because provenance attests *which pipeline* built an artifact, never *whether the pipeline behaved*. Origin is not behaviour.

The maturity reframe matters here: SAST did not *fail*. This is a **category mismatch**, not a tool defect. Static analysis hunts the accidental mistakes of a *trusted-but-fallible* author — the bugs your own developers introduce by accident. This incident has a *deliberately malicious* author writing clean-looking code. The axis is trusted-versus-adversarial author, accidental weakness versus intentional malice — and the CVE record even tells you which one it is: it is classified **CWE-506, "embedded malicious code,"** a malware family, not one of the exploitable-bug classes SAST targets. Which is the framing wrinkle worth naming: CWE-506 is scored from the *package consumer's* side. The CVE names the *symptom* — malware that landed downstream — not the *disease*, the CI/CD trust-boundary chain that produced it.

This is also why detection was so late, and it is the evidence for the whole concept. Everything static or after-the-fact was blind: clean source, clean SBOM, valid provenance, an ephemeral runner, a cache entry that ages off, a pull request the attacker erased. The maintainers learned of the breach from an outside researcher, roughly twenty minutes after the first publish — and even that quick catch was a gift, because the payload broke the test step and published noisily; a more careful attacker who didn't break tests could have published silently for hours. The *one* signal that fired was behavioural and live: network telemetry catching the payload, during install, making anomalous outbound connections to an attacker-controlled domain while the worm propagated. (The credential *exfiltration* the worm performed on victim machines ran over a separate channel again — a public messenger network — not that command-and-control domain; they are distinct observations, worth keeping apart.) The boundary no scanner could see was plainly visible the moment the code *ran and reached for the network*. Watch the live run, not the wreckage.

### Everything worked as intended — including the defence

Here is the line that locks the three ideas into one. `pull_request_target` worked as intended. The cache worked as intended. OIDC worked as intended. And **SAST worked as intended, too** — as did the SBOM and the provenance attestation. Every component in the story, the attack-enabling ones *and* the defensive ones, behaved exactly as designed. Not one of them was broken. The gap was never inside a component; it was structural, in the seams between them. Three concepts — seams, shared state across a trust boundary, static blindness — are finally one idea: when everything is individually correct, the only place left for the danger to live is the edges.

## So what actually closes the seam?

If the bug is in the edges, the fix has to live there too — which is why the most effective countermeasure is architectural, not a checklist item.

The architectural fix is a **trigger-level** two-stage split: build the untrusted fork code on a plain `pull_request` (unprivileged, no secrets, isolated cache scope), then hand the *result* to a separate, privileged `workflow_run` stage that treats it strictly as inert data. The split must be at the *trigger* level, not the job level — that is precisely why TanStack's job-level split failed: `permissions:` doesn't gate the cache, and both jobs ran in the same `pull_request_target` base-repo scope. A fork `pull_request` run instead writes only to the isolated per-PR scope, which the release workflow never reads — so the first handoff cannot form, and because the chain needs every link, cutting that one link collapses the whole attack. Adnan Khan's rule states the boundary plainly: never run untrusted code in `main`'s cache scope if any workflow uses Actions caching. Alongside that, isolate and gate the publishing identity so no job that runs build, test, or cache-restored code can also reach a publish-capable token — and replace post-hoc log review with real-time runner and publish monitoring, since live egress telemetry was the only thing that fired.

The quick wins are worth doing but are the smaller half of the story: prefer `pull_request` over `pull_request_target`, set `persist-credentials: false`, pin third-party actions to full commit SHAs, set `ignore-scripts` so package lifecycle scripts don't auto-run on install, and — the cheapest and most overlooked — *audit your existing `pull_request_target` workflows*, since TanStack's own admission was that theirs had never been audited despite the pattern being a long-known hazard.

## Reflections

The specific bugs here will get patched; TanStack already hardened its workflows. The transferable lesson is a way of looking: **follow the trust, not the code.** Any system assembled from individually-correct components has these seams — cloud IAM role chains, OAuth and SSO federation, service-to-service trust in a microservice mesh, data pipelines, and increasingly the tool-chains we hand to AI agents. Each part is sound, and each quietly assumes something about the output of the part before it. The question to ask is not "is each component secure?" but "what does each one *assume* about the thing that feeds it, and who validates that handoff?"

That is more an organisational point than a technical one. The three boundaries here mapped to three different concerns — pull-request security, cache configuration, publish credentials — and the attack lived in the gaps precisely because no one's remit was the gap. Threat-modelling should enumerate the *edges* as deliberately as the *nodes*, and someone has to own each handoff; a control that perfectly validates its own box while trusting whatever the previous box hands it is not actually a boundary.

It also changed how I think about detection. As attacks move into configuration, shared state, and ephemeral identity, the static paradigm — judging an artifact's form and origin — goes blind, and detection has to move to runtime and to the seams. And it should be designed for the *quiet* attacker, not the lucky catch: this one was caught in twenty minutes only because the payload broke the tests and published noisily. Underneath all of it is a strategic shift worth naming plainly. The industry's move from long-lived secrets to ephemeral OIDC identity was correct — but it relocated the target from the secret *at rest* to the identity *in use*. Protecting credentials now means protecting the runtime moment. And build provenance should be read for what it actually says — *which pipeline produced this* — never as a synonym for *this is safe*.

That, more than any single mitigation, is what I will carry out of this one. The lecturer was right: the danger was never inside a topic. It was in the tiny hole between them.

---

## Reference block

*Dry records, for the reader who wants the receipts (and the source of the application's required links).*

- **CVE:** CVE-2026-45321
- **Severity:** CVSS 3.1 base score **9.6 (Critical)** — vector `AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H`
- **Weakness:** CWE-506 (Embedded Malicious Code)
- **Published:** 2026-05-11, by GitHub, Inc. (CVE Numbering Authority)
- **Affected:** 42 `@tanstack/*` npm packages · 84 malicious versions (two per package)
- **Publish window:** 2026-05-11, ~19:20–19:26 UTC
- **Campaign:** "Mini Shai-Hulud" — a self-propagating npm worm; attributed by StepSecurity to a group it tracks as "TeamPCP"

Authoritative records:

- **NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-45321
- **GitHub Security Advisory (GHSA-g7cv-rxg3-hmpx):** https://github.com/advisories/GHSA-g7cv-rxg3-hmpx — the first-party, GitHub-Reviewed advisory, with the full IOC list and the affected/patched version table.
- **CVE.org record:** https://www.cve.org/CVERecord?id=CVE-2026-45321

Primary and supporting sources:

- **TanStack — "Postmortem: TanStack npm supply-chain compromise"** — the first-party incident report: timeline, the three-part root-cause chain, and the *"none alone is sufficient"* framing. https://tanstack.com/blog/npm-supply-chain-compromise-postmortem
- **StepSecurity — "Mini Shai-Hulud is back"** — campaign analysis, the runtime/egress detection that caught it, and the "TeamPCP" attribution. https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem
- **Adnan Khan — "The Monsters in Your Build Cache: GitHub Actions Cache Poisoning"** (2024) — the cache-poisoning technique class and the "it's all working as intended" verdict. https://adnanthekhan.com/2024/05/06/the-monsters-in-your-build-cache-github-actions-cache-poisoning/
- **StepSecurity — "tj-actions/changed-files is compromised" (CVE-2025-30066)** (2025) — the runner-process-memory OIDC-extraction technique that this incident's payload reused near-verbatim. https://www.stepsecurity.io/blog/harden-runner-detection-tj-actions-changed-files-action-is-compromised
- **GitHub Docs — OpenID Connect** — the OIDC token semantics behind the identity section. https://docs.github.com/en/actions/concepts/security/openid-connect
- **OpenAI — "Our response to the TanStack npm supply chain attack"** — the downstream-consumer impact (two employee devices; macOS certificate update). https://openai.com/index/our-response-to-the-tanstack-npm-supply-chain-attack/
- **Valid SLSA Build Level 3 provenance on the malicious packages** — independently reported across multiple security outlets (BleepingComputer, Vectra AI, Snyk, Socket.dev, Wiz, Infosecurity Magazine, The Hacker News) and consistent with TanStack's first-party post-mortem.

*Link check (2026-05-26): NVD, the GitHub advisory, the TanStack post-mortem, both StepSecurity posts, and Adnan Khan's post were re-fetched directly and resolve, with their quoted facts re-confirmed against the live pages; cve.org and the OpenAI page are client-rendered and were confirmed via their canonical URLs.*
