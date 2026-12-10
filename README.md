# ATT&CK mapping is only useful when it is falsifiable, and almost nobody makes it falsifiable

MITRE ATT&CK gets used as a sticker book: run an action, slap a T-number on it, build a heat map, declare coverage. I have sat on both sides of the table -- mapping operator behavior to ATT&CK during engagements, and reviewing detection programs that built their coverage model on the same framework -- and the consistent failure is that the mappings cannot be wrong. A claim that cannot be wrong ("we cover T1059") is not a claim, it is decoration. The lab in this repo exists to force mappings into falsifiable form: technique, plus mechanism, plus the specific observable that would exist in a specific log source, plus the detection that would or would not have fired. When a mapping carries those four fields, it can be tested, and testing is the entire point.

## Technique IDs are labels; behavior is the unit of analysis

The core mapping error is identifying a technique by surface appearance rather than mechanism. "Used PowerShell" is not T1059.001. The mapping questions that matter: what did the PowerShell do, what was the parent process, was the command obfuscated, did it touch the network, and which of those facts were observable in telemetry. Take a single action and map it honestly -- LSASS memory access is the classic:

- Technique: T1003.001 (OS Credential Dumping: LSASS Memory)
- Mechanism: opening a handle to `lsass.exe` with process access rights `0x1010` (PROCESS_VM_READ | PROCESS_QUERY_INFORMATION), then reading or minidumping
- Expected telemetry: Sysmon Event ID 10 (ProcessAccess) with `TargetImage: *\lsass.exe` and `GrantedAccess` ending in `0x1010`; or MiniDumpWriteDump API calls; or the resulting `.dmp` artifact (Sysmon Event ID 11)
- Detection: does a rule exist on that channel, and did it fire

The same technique can arrive via a dozen tools -- built-in `rundll32.exe comsvcs.dll, MiniDump <pid> C:\Temp\x.dmp full`, a compiled dumper, an EDR-abusing variant -- and the technique ID stays constant while the telemetry signatures differ completely. Teams that map at tool granularity build detections for Mimikatz; teams that map at behavior granularity build detections for the behavior, and those survive tool rotation. The difference this makes: behavioral mapping is the difference between a detection program and a blacklist with a budget.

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

The diff in the last line is where mappings stop being paper. Running the same technique monthly and diffing expected-versus-received telemetry catches the silent failures -- an agent that stopped forwarding, a field extraction that vanished after a parsing change, a channel that rolled over before collection. The harness costs an hour to build and converts every future mapping claim into a measurement.

## Threat-informed means starting from adversaries, not from your tool inventory

The inversion that plagues detection programs: they start from what their EDR claims to cover and work backward to a coverage narrative. Threat-informed defense starts from the adversaries who matter -- the groups that target your sector and their observed TTPs per ATT&CK Groups and public reporting -- and works forward to telemetry. The lab version is straightforward and uncomfortable: take the techniques attributed to two or three real actors relevant to your organization, and for each, answer whether your environment would generate a signal. The gap analysis falls out anchored to demonstrated intent rather than a generic matrix, and it changes procurement conversations: "we cannot see credential dumping via process injection on legacy servers" is an evidence-based purchase argument, not a vendor pitch.

## Red team output should arrive pre-mapped, and most of it does not

On the offensive side the discipline gap is equally real. Reports list actions and findings and leave the mapping work to the client's detection engineers, who were not present when the actions happened and cannot reconstruct the observables from a screenshot. The fix is procedural and cheap: every operator logs technique IDs at the time of the action, together with the specific observable that existed -- the process lineage, the network flow, the artifact on disk, the event ID that should have captured it. Then the debrief is concrete: here is the behavior, here is what your EDR logged, here is the alert that should have fired and did not. A story that changed how I scope the appendix: in one telecom engagement the single highest-value deliverable was not the Domain Admin path -- it was a two-page appendix mapping our eleven detectable actions to the client's SIEM, four of which had produced events that sat unqueried because the field extraction was broken. The client fixed the extraction in a day. The Domain Admin path took a quarter. Map the observables; they are what defenders can actually consume.

## Emulation is where mapping earns its keep, and staleness is its enemy

Adversary emulation -- structured sequences of mapped behaviors, whether from public intelligence or atomic-style technique tests -- is the natural lab format, and it degrades fast. Emulation plans rot as both adversary behavior and environment drift: you validate the 2021 shape of a technique while the current one walks past. The maintenance discipline is unglamorous and mandatory: periodic re-runs, technique lists reviewed against current reporting, detections re-validated after every agent upgrade and every SIEM migration. Teams that treat ATT&CK coverage as a product with a release cycle produce matrices that mean something; teams that treat it as a one-time assessment produce a snapshot that was wrong by the time it was printed.

ATT&CK is a language, and like any language it is only as useful as the precision of the sentences you build with it -- a matrix full of technique IDs tells you nothing, but a sentence like "this behavior generates this event on this source, and nothing fired" is worth a quarter of detection engineering.

A heat map of ATT&CK coverage is a picture of your assumptions -- the only coverage that counts is the one where you can name the log source, the detection, and the human who would have responded at 3 a.m.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
