# ATT&CK mapping is only useful when it is falsifiable, and almost nobody makes it falsifiable

MITRE ATT&CK gets used as a sticker book: run an action, slap a T-number on it, build a heat map, declare coverage. I have sat on both sides -- mapping operator behavior to ATT&CK during engagements, reviewing detection programs that built coverage on the same framework -- and the consistent failure is that the mappings cannot be wrong. A claim that cannot be wrong ("we cover T1059") is not a claim; it is decoration. This lab forces mappings into falsifiable form: technique, mechanism, the specific observable in a specific log source, the detection that would or would not have fired. A mapping with those four fields can be tested, and testing is the point.

## Technique IDs are labels; behavior is the unit of analysis

The core mapping error is identifying a technique by surface appearance, not mechanism. "Used PowerShell" is not T1059.001. The questions: what did the PowerShell do, what was the parent, was it obfuscated, did it touch the network, which of those facts were observable. Map one action honestly -- LSASS memory access:

- Technique: T1003.001 (OS Credential Dumping: LSASS Memory)
- Mechanism: opening a handle to `lsass.exe` with process access rights `0x1010` (PROCESS_VM_READ | PROCESS_QUERY_INFORMATION), then reading or minidumping
- Expected telemetry: Sysmon Event ID 10 (ProcessAccess) with `TargetImage: *\lsass.exe` and `GrantedAccess` ending in `0x1010`; or MiniDumpWriteDump API calls; or the resulting `.dmp` artifact (Sysmon Event ID 11)
- Detection: does a rule exist on that channel, and did it fire

The same technique arrives via a dozen tools -- `rundll32.exe comsvcs.dll, MiniDump <pid>`, a compiled dumper, an EDR-abusing variant -- the technique ID constant while telemetry signatures differ completely. Teams mapping at tool granularity build detections for Mimikatz; teams mapping at behavior granularity build detections for the behavior, and those survive rotation. Behavioral mapping is the difference between a detection program and a blacklist with a budget.

## Paper coverage: the model that explains why heat maps lie

Here is the model organizing every failure I review: paper coverage. A coverage claim passes through four links from real to reported: the behavior happens, the sensor sees it, the pipeline delivers, a human acts. Paper coverage is what exists when the first link is assumed and the rest asserted: the vendor matrix says the agent covers T1003.001, so the program marks it covered, and nobody verified the agent is deployed on the legacy hosts where credential dumping happens, that the Sysmon channel ships, that extraction survived the last parsing change, or that the alert lands in a queue a human reads. Each link has its own failure rate and owner, which is why paper coverage is stable -- no single team owns the chain, so no single team discovers it broken end to end. The numbers make the decay concrete: 150 mapped techniques, each on four links holding at 90 percent, gives an end-to-end hold of about 0.9^4 -- roughly 66 percent -- so a third of the matrix is silently dark, and that is the optimistic case where every link was ever validated. The model also shapes the fix: coverage probes (below) test individual chains, and the real metric is not techniques mapped but chains validated last quarter. Taking over a program, the first artifact I ask for is not the heat map -- it is the list of chains anyone has actually walked. The honest answer is usually short, and that short list is the program.

## Coverage without visibility is a picture of your assumptions

ATT&CK's visual density creates a false impression of measurability. A heat map of "covered" techniques -- vendor matrix or rules count -- answers the wrong question. The correct question: for each technique, here, with this logging, would the behavior be visible, and would anyone act. Visibility and coverage are different axes, and there is a third: response. You can hold a Sigma rule for T1003.001 (paper coverage) while the Sysmon config never loaded on 80 percent of endpoints (no visibility), or the alert fires into a queue nobody staffs after 18:00 (no response). The measurement separating the axes is a coverage probe -- run the technique on a sampled host and compare what the SIEM received:

```
:: on the sampled endpoint
wevtutil qe Microsoft-Windows-Sysmon/Operational /c:3 /rd:true /f:text
:: in the SIEM for the same host and minute
index=sysmon host=LABWKS01 earliest=-5m latest=now | stats count by EventID
:: both sides counted; if they disagree, you have found a coverage
:: gap that no vendor matrix and no rule inventory would have shown
```

The exercise teaching this in an afternoon: pick ten techniques from your threat model, trace each through the chain -- action, log source, detection, analyst response -- and mark where it breaks. In most environments the chain breaks earlier than anyone documents. Why does the exercise keep getting postponed? Because the result is an embarrassment with a date on it -- exactly why it belongs first.

## The mapping artifact: what a good row looks like

Every mapping here is held to this granularity:

| Technique | Mechanism (not tool) | Log source / event | Detection state | What breaks the chain |
|---|---|---|---|---|
| T1003.001 | LSASS handle 0x1010 | Sysmon EID 10 | rule exists, fires | Sysmon not deployed on legacy OS |
| T1053.005 | schtasks /create from Office parent | Sysmon EID 1 + Security 4698 | rule fires, no triage runbook | analyst queue, not telemetry |
| T1547.001 | Run key value write | Sysmon EID 13 | rule exists | channel misparsed, no field match |
| T1558.003 | Kerberoast (RC4 TGS request) | Security 4769 enc 0x17 | no rule | event collected, never onboarded |
| T1021.001 | RDP lateral, anomalous source | 4624 LogonType 10 | rule fires on volume | tuned to death, fires never |

Three of those five rows are not detection failures -- pipeline, onboarding, and process failures wearing technique IDs. That is the argument for this granularity: it names the owner. A heat map cannot say "fix the field extraction"; a mapping row can.

## The operator decision path: forks that decide whether the program is real

Fork one, day one: detections first or visibility first? The tempting option is detections -- writing rules feels like progress, and Sigma authoring is satisfying and countable. Wrong: a rule written before its source is validated is a sentence about a stream you have never read; the first month walks log sources (channel enabled, shipped, parsed), then writes rules against proven streams. Fork two: the CISO asks how many techniques you cover; the tempting answer is the rule count. Wrong: the count that matters is validated chains, and the honest answer -- "34 chains walked this quarter, 9 failed" -- is worth more than a fabricated 150, because it comes with fixable failures. I watched a detection lead give that answer in a budget meeting and get his staffing increase; the inflated matrices got nods. Fork three: atomic tests run as administrator in a lab and pass, and the tempting conclusion is "we detect T1003.001." Wrong -- the lab validated the mechanism on one host, one agent version, one account context, and production fails for reasons labs never contain: the 32-bit process on the legacy server, the service account with a different Sysmon config, the host where last night's upgrade broke the channel. Right recovery: sampling -- the same probe on a stratified sample of real endpoints (OS build, agent version, role) before the row turns green. The forks point one way: every shortcut trades a little honesty now for a lot of false confidence later, always discovered during the incident.

## The lab harness: run the action, capture the observable, diff the coverage

The lab is deliberately small, because the barrier to honest mapping is effort. One machine, Sysmon loaded, events captured locally -- a single technique run produces a ground-truth artifact to diff against the SIEM:

```
:: capture ground truth on the lab host (admin)
logman create trace labmap -p {57702e4d-5db4-4e4c-b1a6-4a5a2f1f1d0e} -o lab.etl -ets
rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 700 C:\Temp\lab.dmp full
logman stop labmap -ets
wevtutil qe Security "/q:*[System[(EventID=4688)]]" /f:text /c:20
wevtutil qe Microsoft-Windows-Sysmon/Operational /q:"*[System[(EventID=10)]]" /f:text /c:20
:: expected: one EID 10 row, TargetImage lsass.exe, GrantedAccess 0xffff-class
:: then export and diff against what the SIEM received for the same minute
```

The diff is where mappings stop being paper. Running the technique monthly and diffing expected-versus-received catches silent failures -- an agent that stopped forwarding, an extraction that vanished after a parsing change, a channel that rolled over. The harness costs an hour to build and turns every mapping claim into a measurement. The maintenance math decides whether the program survives its calendar: ten techniques a month at 15 minutes of probe-and-diff keeps 120 chains honest for two and a half hours -- the cheapest quality control in the program, and the most deferred because it produces embarrassment instead of tickets.

## Threat-informed means starting from adversaries, not from your tool inventory

The inversion plaguing programs: they start from what the EDR claims to cover and work backward to a narrative. Threat-informed defense starts from the adversaries who matter -- the groups targeting your sector, their TTPs per ATT&CK Groups and public reporting -- and works forward to telemetry. The lab version is straightforward and uncomfortable: take the techniques of two or three real actors relevant to your organization and answer whether your environment would generate a signal. The gap analysis falls out anchored to demonstrated intent, not a generic matrix, and it changes procurement: "we cannot see credential dumping via process injection on legacy servers" is an evidence-based purchase argument, not a vendor pitch.

## Red team output should arrive pre-mapped, and most of it does not

The offensive side has the same gap. Reports list actions and findings and leave mapping to the client's engineers, who were not present and cannot reconstruct observables from a screenshot. The fix is procedural and cheap: every operator logs technique IDs at action time with the specific observable -- lineage, flow, artifact on disk, the event ID that should have captured it. The debrief is then concrete: here is the behavior, here is what your EDR logged, here is the alert that should have fired and did not. A story that changed how I scope appendices: in one telecom engagement the highest-value deliverable was not the Domain Admin path -- it was a two-page appendix mapping our eleven detectable actions to the client's SIEM, four producing events sitting unqueried because extraction was broken. The client fixed the extraction in a day; the Domain Admin path took a quarter. Map the observables; they are what defenders can consume.

## Failure modes: how mapping programs lie to themselves

Each stage has a lying mode, and the wrong response cements it. The probe runs, the SIEM shows nothing, the endpoint clearly logged: two causes -- collection broken (check forwarder status and index volume) or the search wrong (host-SIEM time skew is the classic; the wrong recovery, "we do not detect this," poisons the matrix with a false negative). The endpoint shows nothing while the SIEM has events: the local query used the wrong channel or an excluding filter -- the wrong recovery is assuming the agent missed it. The detection fires in the lab and the team declares victory: the rule was written against the lab's own noise; the right validation is the probe against sampled production hosts. Rules that fired loudly in month one and never again: that is tuning, and tuning without re-validation is the quiet death of coverage -- the row stays green while thresholds grow past any real attacker. And the meta-failure: the emulation plan passes everything, quarter after quarter, with zero failures. A validation program that never fails is not good -- it is a test that has stopped measuring; the right recovery is harder techniques, older platforms, and the account contexts production actually uses. The lab's whole value is that it can fail; the day it cannot, it is decoration with a schedule.

## Emulation is where mapping earns its keep, and staleness is its enemy

Adversary emulation -- structured sequences of mapped behaviors -- is the natural lab format, and it degrades fast. Emulation plans rot as behavior and environment drift: you validate the 2021 shape while the current one walks past. The maintenance discipline is unglamorous and mandatory: periodic re-runs, technique lists reviewed against current reporting, detections re-validated after every agent upgrade and SIEM migration. Teams treating coverage as a product with a release cycle produce matrices that mean something; teams treating it as a one-time assessment produce a snapshot wrong by print time.

ATT&CK is a language, useful only to the precision of its sentences -- a matrix full of technique IDs tells you nothing, but "this behavior generates this event on this source, and nothing fired" is worth a quarter of detection engineering.

A heat map of ATT&CK coverage is a picture of your assumptions -- the only coverage that counts names the log source, the detection, and the human who would have responded at 3 a.m.


## The dialectic: breadth of matrix or depth of chain

Detection programs argue this constantly, with evidence on both sides. The breadth position: a program responsible for the whole matrix forces prioritization across the lifecycle and prevents tunnel vision where a team perfects credential-dumping coverage while ransomware staging walks in uncovered. The depth position: a program walking 30 chains end to end knows its telemetry, owns every failure point by name, and produces staff who validate anything new in hours, while the broad program owns a picture painted by vendor matrices and nobody's hands. Both fail without the other, so: depth first on the techniques your threat model names, breadth second as an annotated map of what remains -- marked unvalidated, the one state paper coverage never admits to. The sequence matters because the annotation habit is the product: a program writing "validated, chain broken at field extraction" on 30 rows has learned the skill that makes eventual breadth meaningful. Reversed -- breadth first -- the program learns only to fill in cells, the skill paper coverage is made of. Depth is not coverage's opposite; it is the only observed route to coverage that survives production.

## End-to-end trace: one technique from matrix cell to validated chain

Follow T1003.001 through the full discipline. Step one: the claim in falsifiable form -- mechanism (LSASS handle 0x1010), log source (Sysmon EID 10), expected fields (TargetImage lsass.exe, GrantedAccess 0x1010), detection (Sigma rule on that channel), owner (named). Step two, the visibility probe: the lab host runs the comsvcs MiniDump, the local EID 10 row appears with expected fields -- and the SIEM shows the event with GrantedAccess extracted as a string, breaking the rule's regex: a failure no heat map would ever show. Step three, the fix is named and owned: parsing corrects the extraction, the row stays red until re-probed. Step four, sampling: the probe on a stratified sample -- a legacy 2012 server, a server whose agent upgraded last month, a standard workstation -- and the legacy server reveals the agent was never deployed, turning "covered" into a procurement conversation with evidence. Step five, the response link: the alert fires, a test ticket routes to the on-call queue, acknowledged in eleven minutes -- the fourth link validated on a Tuesday afternoon, not assumed at 3 a.m. The row turns green five weeks after the cell was first colored, and unlike the heat-map version, this green comes with a date, the probe pcap, four artifact links, and a re-validation date. That is what a covered technique costs -- and why a program claiming 150 at once claims something it never purchased.

## Actor tiers and what each one demands from the matrix

Different adversaries stress the coverage model in different places, and the program should know which tier it is built for. Tier one, the commodity operator: noisy, documented techniques -- rows cheap to validate, probes low-risk; the training ground for the probe discipline, not the justification for the program. Tier two, the professional crew: tool rotation at build speed -- behavior-level mapping earns its keep, because techniques persist while tools change weekly; a program mapped at tool granularity cannot see this tier at all. Tier three, the targeted-intrusion operator: low-and-slow behavior in valid account contexts, technique IDs identical to admin activity -- coverage here is less the row than the baseline and response links, including "would this alert fire at 2 a.m. against a legitimate-looking session." Tier four, the state-aligned adversary: they probe your visibility before acting -- a failed credential-dump attempt generating no alert is reconnaissance, and the only defense is a chain actually validated; this tier finds every paper claim within a week. The honest scope statement names its tiers: most programs saying "we follow ATT&CK" are built for tier one, staffed for tier two, and will meet tier four with a matrix never walked.

## Detection engineering: the chain as a monitored object

Once validated, a chain becomes an object the SIEM should watch, not a row in a document. The core pair:

```
# Chain-health probe: does each validated source still produce expected volume
index=sysmon host=* sourcetype=* earliest=-1h
| stats count by host, EventID
| lookup chain_map EventID OUTPUT technique, last_validated
| where isnull(count) OR count=0

# Rule liveness: validated rules that have fired zero times since validation
index=notable detections_source="sigma" 
| lookup rule_validation rule_name OUTPUT validated_date
| where isnull(first_fire) AND validated_date < relative_time(now(), "-90d@d")
```

In prose: the chain-health probe turns every validated chain into a standing telemetry assertion -- a source going quiet or a channel stopping expected event IDs pages someone before an incident discovers it, the difference between a coverage program and a picture; the rule-liveness query operationalizes the "tuned to death" failure above, because a rule that fired loudly in month one and never again is either great or dead, and only the query says which; the maintenance arithmetic becomes a scheduled search -- ten probes a month, each diffing expected-versus-received, reported as chains walked per quarter. Each rule is validated against injected failure -- a forwarder stopped, an extraction broken, a channel rolled over -- and the probes must catch all three before anyone trusts them on the fleet, because a monitor missing its own scripted failures is paper coverage monitoring paper coverage.

## What I would hunt next

The program review closes with a queue, each item one bounded session. First, the unvalidated-inventory census: export every technique the matrix claims, diff against the walked-chains list, publish the remainder as the actual backlog -- the distance between claimed and walked is the program's true size, invisible in a heat map. Second, the field-extraction audit: run the probe's SIEM side against every onboarded Sysmon channel and check GrantedAccess, TargetImage, CommandLine, and Image extract as typed fields -- extraction drift is the most common silent failure, fixable in an afternoon once named. Third, the legacy-host coverage map: query agent deployment against the OS-build inventory and name every host class where the agent never shipped -- where credential dumping and lateral movement actually happen, and each is a chain that cannot exist. Fifth, the response-link rehearsal: fire one benign test alert per on-call queue at 2 a.m. on a scheduled night and measure acknowledgment -- the link nobody validates and the one the incident depends on. Fifth, the red-team pre-mapping pilot: in the next purple-team exercise, require technique-plus-observable logging at action time, and diff claimed observables against what the SIEM received -- the pilot converts reporting discipline into a standing contract, and the first exercise running it will find the same broken extraction I find in every program. Each item is one quiet session with an artifact -- the whole ethos: mappings that can fail, probes that do fail, a matrix that shrinks until it is true.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
