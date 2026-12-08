# MITRE ATT&CK Mapping Lab

ATT&CK is a communication standard before it is a knowledge base. When I report "T1059.001 via WMI with a suspended-parent pattern," the SOC lead and the CISO both know exactly what happened and can act; when I report "malicious PowerShell," nobody can. This lab trains the mapping skill in both directions: from raw telemetry to technique, and from technique to detection decision.

## Why mapping matters more than people expect

Mapping quality is detection quality. A SOC that thinks in technique terms asks "what telemetry does T1003.001 require and do we collect it," which is answerable; a SOC that thinks in tool terms asks "do we detect Mimikatz," which becomes false the next time the tool changes. The lab exists because this shift is learnable but not automatic, and because most training material demonstrates mapping from clean examples rather than from the messy event logs engagements actually produce.

## Lab exercises

The trace-back exercise hands you a raw sequence of Sysmon and Windows event entries from a scripted attack chain, and asks for the technique chain with confidence levels per step. The comparison against the reference chain is where learning happens: most people over-map the techniques the tooling made loud and under-map the quiet ones the chain actually required. The coverage exercise starts from an ATT&CK Navigator layer of your own detections and asks for the top ten uncovered techniques that matter for your threat model specifically, not the generic top ten; the discipline of choosing matters more than the list. The false-precision drills are the corrective: scenarios where mapping to a sub-technique is wrong, and where the over-precision actively misleads the detection team into writing rules for telemetry that does not exist. The emulation-to-detection loop is the full cycle: emulate a technique, capture telemetry, write the rule, re-test, and record whether the rule survives contact with a second variation of the same technique.

## Templates

The lab ships the templates I use on engagements: an engagement-to-Navigator layer export format so every red team deliverable produces a machine-readable coverage artifact; a per-technique detection card with data source, event fields, baseline noise, and known bypasses, which is the artifact that makes ATT&CK actionable for a SOC; and a debrief structure that connects each mapped technique to one of three dispositions: working detection, tuned detection, or accepted and documented gap. The three-disposition rule matters, because techniques that end in no disposition are how coverage decks drift from reality.

## Field notes on where mapping goes wrong

Two failure patterns dominate. Mapping the tool instead of the behavior: tool names age and techniques do not, and reports organized around tools are obsolete within a release cycle. Mapping aspirations instead of evidence: writing T1078 into the chain because the adversary "must have used valid accounts" when the telemetry actually proves only that a session existed; the confidence level per mapping exists precisely to prevent this. A third pattern is worse because it hides: mapping only what your own tooling made visible, which produces coverage pictures that reflect the red team's toolkit rather than the adversary's option space. The corrective is to map the chain as the behavior requires it, then annotate which steps your evidence covers.

## Detection and reporting angle

Every exercise ends in a detection artifact, because mapping without a downstream decision is trivia. In red team reports, the ATT&CK appendix is the artifact I expect the client's detection engineers to actually use, and I write it for them: technique, evidence reference, telemetry observed, and the gap or detection that closes it. In purple team contexts, the lab's disposition model feeds directly into the exercise backlog, which is the connection this repository shares with the purple team exercise library.

## Scope and authorization

All exercises run against lab telemetry or your own authorized engagement data, and the emulation-to-detection loop assumes the same authorization discipline as any offensive work. The lab contains no adversary tooling; it consumes telemetry and produces mapping and detection artifacts.