"""Samsung Download-Mode support (Odin protocol via a pinned Heimdall).

Samsung devices expose no fastboot on the stock bootloader. The only servicing
write path is the Odin protocol spoken by the bootloader's Loke in Download
Mode. Cairn talks to it exclusively through the MIT-licensed Heimdall client as
a separate, version-pinned process (repo rule 6; ADR-033). Samsung firmware
packages are BL/AP/CP/CSC ``.tar.md5`` archives; their inspection lives in
:mod:`cairn.samsung.package`, the partition-table parsing in
:mod:`cairn.samsung.pit`, and the safety rules SR-021/022/023 in the safety
engine. Every write is gated by the same safety engine, journal, and
simulator-first discipline as the fastboot path (ADR-027, ADR-032).
"""
