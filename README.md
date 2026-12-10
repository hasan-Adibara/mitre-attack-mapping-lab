# ATT&CK mapping is only useful when it is falsifiable, and almost nobody makes it falsifiable

MITRE ATT&CK gets used as a sticker book: run an action, slap a T-number on it, build a heat map, declare coverage. I have sat on both sides of the table -- mapping operator behavior to ATT&CK during engagements, and reviewing detection programs that built their coverage model on the same framework -- and the consistent failure is that the mappings cannot be wrong. A claim that cannot be wrong ("we cover T1059") is not a claim, it is decoration. The lab in this repo exists to force mappings into falsifiable form: technique, plus mechanism, plus the specific observable that would exist in a specific log source, plus the detection that would or would not have fired. When a mapping carries those four fields, it can be tested, and testing is the entire point.

## Technique IDs are labels; behavior is the unit of analysis

The core mapping error is identifying a technique by surface appearance rather than mechanism. "Used PowerShell" is not T1059.001. The mapping questions that matter: what did the PowerShell do, what was the parent process, was the command obfuscated, did it touch the network, and which of those facts were observable in telemetry. Take a single action and map it honestly -- LSASS memory access is the classic:

- Technique: T1003.001 (OS Credential Dumping: LSASS Memory)
- Mechanism: opening a handle to `lsass.exe` with process access rights `0x1010` (PROCESS_VM_READ | PROCESS_QUERY_INFORMATION), then reading or minidumping
- Expected telemetry: Sysmon Event ID 10 (ProcessAccess) with `TargetImage: *\lsass.exe` and `GrantedAccess` ending in `0x1010`; or MiniDumpWriteDump API calls; or the resulting `.dmp` artifact (Sysmon Event ID 11)
- Detection: does a rule exist on that channel, and did it fire

The same technique can arrive via a dozen tools -- built-in `rundll32.exe comsvcs.dll, MiniDump <pid> C:\Temp\x.dmp full`, a compiled dumper, an EDR-abusing variant -- and the technique ID stays constant while the telemetry signatures differ completely. Teams that map at tool granularity build detections for Mimikatz; teams that map at behavior granularity build detections for the behavior, and those survive tool rotation. The difference this makes: behavioral mapping is the difference between a detection program and a blacklist with a budget.

## Paper coverage: the model that explains why heat maps lie

Here is the model that organizes every failure I review in detection programs: call it paper coverage. A coverage claim passes through four links on its way from being real to being reported -- the behavior happens, the sensor sees it, the pipeline delivers it correctly, a human acts. Paper coverage is what exists when only the first link is assumed and the rest are asserted: the vendor matrix says the agent covers T1003.001, so the program marks it covered, and nobody ever verified that the agent is deployed on the legacy hosts where credential dumping would actually happen, that the Sysmon channel ships, that the field extraction survived the last parsing change, or that the alert lands in a queue a human reads. Each link has its own failure rate and its own owner, which is why paper coverage is so stable over time -- no single team owns the whole chain, so no single team ever discovers it is broken end to end. The numbers make the decay concrete: a detection program with 150 mapped techniques, each depending on a chain of four links that each hold at 90 percent reliability, has an end-to-end hold rate of about 0.9^4 -- roughly 66 percent -- meaning a third of the matrix is silently dark at any moment, and that is the optimistic case where every link was ever validated at all. The model also gives the fix its shape: coverage probes (the exercise below) test individual chains, and the program's real metric is not techniques mapped but chains validated in the last quarter. When I take over a detection program, the first artifact I ask for is not the heat map -- it is the list of chains anyone has actually walked. The honest answer is usually a short list, and that short list is the program.

## Coverage without visibility is a picture of your assumptions

ATT&CK's visual density creates a false impression of measurability. A heat map of "covered" techniques -- from a vendor matrix or a rules-in-place count -- answers the wrong question. The correct question is: for each technique, in this environment, with this logging, would the behavior be visible, and would anyone act on it. Visibility and coverage are different axes, and there is a third: response. You can hold a Sigma rule for T1003.001 (coverage on paper) while the required Sysmon configuration never loaded on 80 percent of endpoints (no visibility), or the alert fires into a queue nobody staffs after 18:00 (no response). The measurement that separates the axes is a coverage probe -- run the technique on a sampled host and compare what the SIEM received:

```
:: on the sampled endpoint
wevtutil qe Microsoft-Windows-Sysmon/Operational /c:3 /rd:true /f:text
:: in the SIEM for the same host and minute
index=sysmon host=LABWKS01 earliest=-5m latest=now | stats count by EventID
:: both sides counted; if they disagree, you have found a coverage
:: gap that no vendor matrix and no rule inventory would have shown
```

The lab exercise that teaches this in an afternoon: pick ten techniques relevant to your threat model and trace each through the chain -- adversary action, log source, detection, analyst response -- and mark precisely where it breaks. In most environments the chain breaks earlier than anyone wants to document. Why does the exercise keep getting postponed? Because the result is an embarrassment with a date on it, and that is exactly why it belongs first.

## The mapping artifact: what a good row looks like

This is the granularity every mapping in this repo is held to:

| Technique | Mechanism (not tool) | Log source / event | Detection state | What breaks the chain |
|---|---|---|---|---|
| T1003.001 | LSASS handle 0x1010 | Sysmon EID 10 | rule exists, fires | Sysmon not deployed on legacy OS |
| T1053.005 | schtasks /create from Office parent | Sysmon EID 1 + Security 4698 | rule fires, no triage runbook | analyst queue, not telemetry |
| T1547.001 | Run key value write | Sysmon EID 13 | rule exists | channel misparsed, no field match |
| T1558.003 | Kerberoast (RC4 TGS request) | Security 4769 enc 0x17 | no rule | event collected, never onboarded |
| T1021.001 | RDP lateral, anomalous source | 4624 LogonType 10 | rule fires on volume | tuned to death, fires never |

Three of those five rows are not detection failures -- they are pipeline, onboarding, and process failures wearing technique IDs. That is the whole argument for this granularity: it names the owner. A heat map cannot say "fix the field extraction"; a mapping row can.

## The operator decision path: forks that decide whether the program is real

Fork one, the day the program starts: build detections first or validate visibility first? The tempting option is detections -- writing rules feels like progress, and Sigma authoring is a satisfying, countable activity. Wrong turn: a rule written before its log source is validated is a sentence about a data stream you have never read; the first month of a real program is spent walking log sources (is the channel enabled, is it shipped, is it parsed into fields) and only then writing rules against streams proven to arrive. Fork two, the coverage-count fork: the CISO asks how many techniques you cover and the tempting answer is the rule count. Wrong turn, for the reason the paper-coverage model gives: the count that matters is validated chains, and the honest answer -- "34 chains walked this quarter, 9 failed" -- is worth more to the program than a fabricated 150, because it comes with failures you can fix. I have watched a detection lead give the honest version of that answer in a budget meeting and get his staffing increase; the inflated-matrix programs in the same meeting got nods and nothing else. Fork three, the emulation fork: atomic-style tests run as administrator in a lab and pass, and the tempting conclusion is "we detect T1003.001." Wrong turn -- the lab test validated the mechanism on one host with one agent version under one account context, and production fails for reasons labs never contain: the 32-bit process on the legacy server, the service account whose Sysmon config differs, the host where the agent was upgraded last night and the channel broke. The right recovery is sampling: the same probe run on a stratified sample of real endpoints (by OS build, by agent version, by role) before the technique's row turns green. The forks all point the same direction: every shortcut in this discipline trades a small amount of honesty now for a large amount of false confidence later, and the false confidence is always discovered during the incident.

## The lab harness: run the action, capture the observable, diff the coverage

The lab is deliberately small, because the barrier to honest mapping is effort. One machine, Sysmon loaded, events captured locally with a filter, and a single technique run produces a ground-truth artifact you can diff against the SIEM:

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

The diff in the last line is where mappings stop being paper. Running the same technique monthly and diffing expected-versus-received telemetry catches the silent failures -- an agent that stopped forwarding, a field extraction that vanished after a parsing change, a channel that rolled over before collection. The harness costs an hour to build and converts every future mapping claim into a measurement. Do the maintenance math, because it decides whether the program survives its own calendar: ten techniques per month at roughly 15 minutes of probe-and-diff each is two and a half hours of work per month to keep 120 technique-chains honest -- the cheapest quality control in the entire security program, and the one most often deferred because it produces embarrassment instead of tickets.

## Threat-informed means starting from adversaries, not from your tool inventory

The inversion that plagues detection programs: they start from what their EDR claims to cover and work backward to a coverage narrative. Threat-informed defense starts from the adversaries who matter -- the groups that target your sector and their observed TTPs per ATT&CK Groups and public reporting -- and works forward to telemetry. The lab version is straightforward and uncomfortable: take the techniques attributed to two or three real actors relevant to your organization, and for each, answer whether your environment would generate a signal. The gap analysis falls out anchored to demonstrated intent rather than a generic matrix, and it changes procurement conversations: "we cannot see credential dumping via process injection on legacy servers" is an evidence-based purchase argument, not a vendor pitch.

## Red team output should arrive pre-mapped, and most of it does not

On the offensive side the discipline gap is equally real. Reports list actions and findings and leave the mapping work to the client's detection engineers, who were not present when the actions happened and cannot reconstruct the observables from a screenshot. The fix is procedural and cheap: every operator logs technique IDs at the time of the action, together with the specific observable that existed -- the process lineage, the network flow, the artifact on disk, the event ID that should have captured it. Then the debrief is concrete: here is the behavior, here is what your EDR logged, here is the alert that should have fired and did not. A story that changed how I scope the appendix: in one telecom engagement the single highest-value deliverable was not the Domain Admin path -- it was a two-page appendix mapping our eleven detectable actions to the client's SIEM, four of which had produced events that sat unqueried because the field extraction was broken. The client fixed the extraction in a day. The Domain Admin path took a quarter. Map the observables; they are what defenders can actually consume.

## Failure modes: how mapping programs lie to themselves

Each stage of the lab has a lying mode, and the wrong response cements the lie. The probe runs and the SIEM shows nothing while the endpoint clearly logged: two very different causes -- collection is broken (check the forwarder's status and the index's recent volume for that host) or the search is wrong (time skew between host and SIEM is the classic; the wrong recovery is "we do not detect this technique," which poisons the matrix with a false negative). The endpoint shows nothing while the SIEM has events: the local query used the wrong channel name or a filter that excluded the event -- the wrong recovery is assuming the agent missed the behavior. The detection fires during the lab and the team declares victory: the lab fired because the rule was written against the lab's own noise, and production behavior will differ; the right validation is the probe against sampled production hosts, not the demo host. Rules that fired loudly in month one and never again: that is tuning, and tuning without re-validation is the quiet death of coverage -- the row stays green while the rule's thresholds have grown past any real attacker. And the meta-failure: the emulation plan passes everything, quarter after quarter, with zero failures. A validation program that never fails is not a good program -- it is a test that has stopped measuring, and the right recovery is choosing harder techniques, older platforms, and the account contexts production actually uses. The lab's whole value is that it can fail; the day it cannot, it has become decoration with a schedule.

## Emulation is where mapping earns its keep, and staleness is its enemy

Adversary emulation -- structured sequences of mapped behaviors, whether from public intelligence or atomic-style technique tests -- is the natural lab format, and it degrades fast. Emulation plans rot as both adversary behavior and environment drift: you validate the 2021 shape of a technique while the current one walks past. The maintenance discipline is unglamorous and mandatory: periodic re-runs, technique lists reviewed against current reporting, detections re-validated after every agent upgrade and every SIEM migration. Teams that treat ATT&CK coverage as a product with a release cycle produce matrices that mean something; teams that treat it as a one-time assessment produce a snapshot that was wrong by the time it was printed.

ATT&CK is a language, and like any language it is only as useful as the precision of the sentences you build with it -- a matrix full of technique IDs tells you nothing, but a sentence like "this behavior generates this event on this source, and nothing fired" is worth a quarter of detection engineering.

A heat map of ATT&CK coverage is a picture of your assumptions -- the only coverage that counts is the one where you can name the log source, the detection, and the human who would have responded at 3 a.m.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
