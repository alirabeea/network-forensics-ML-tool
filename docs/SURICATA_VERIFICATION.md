# Offline signature verification

The December 6, 2026 replay used Homebrew Suricata 8.0.8 and suricata-update 1.3.8 on Apple Silicon macOS. Both the standalone CLI and the application loaded 53,670 rules with zero failed or skipped rules. The upstream archive was Emerging Threats Open for 8.0.8. The updater merged the installed Suricata event rules and enabled flowbit dependencies. No project-specific rules were added. The active YAML sends only alerts to regular EVE JSON. [ET Open archive](https://rules.emergingthreats.net/open/suricata-8.0.8/emerging.rules.tar.gz)

| Artifact | SHA-256 |
| --- | --- |
| ET Open archive | `314652ab080d3116c87dabbc68bf31f716b28add6377b8fb09e79cbfe62e442c` |
| Merged rules | `1fb66953efe69d34069f8164d75cd80649516cb9313b0b0750c3fd77f72319c6` |
| Wireshark `slammer.pcap` | `8cfffbc7799d9ac9c3d93e194e246ca539e0a26790bebde82290aec413e51dd7` |
| Bootcamp `set6.pcap` | `bffb320de4361fafae783d7d01145cb3d9ee6b2ef4b3c957c2cbe8826df55d8d` |
| Wireshark HTTP control | `0a9df2fa7fc8bcda8d336b3ebbf1f6b215a55734721ffbe3ff67a4fa7a4dd703` |
| tcpdump DNS UDP control | `dcb83420e7512dd4085e790d40a040bc5749decb5e551fb807da5689b990fa65` |
| Wireshark HTTP redirects control | `ff432a6b71d06cd20720f7763e584014edd0a43c3b55981c682d1b7640207abc` |

| Capture | Packets | Flows | ML flags (LR / RF / HGB) | Raw EVE alerts | Checksum diagnostics | Combined findings (HGB) |
| --- | ---: | ---: | --- | ---: | ---: | ---: |
| Slammer | 1 | 1 | 0 / 0 / 0 | 2 | 0 | 1 |
| Bootcamp set6 | 738 | 38 | 0 / 0 / 0 | 42 | 0 | 17 |
| Wireshark HTTP | 28 | 2 | 0 / 1 / 0 | 28 | 28 | 0 |
| tcpdump DNS UDP | 2 | 1 | 0 / 0 / 0 | 0 | 0 | 0 |
| Wireshark HTTP redirects (PCAPNG) | 271 | 48 | 0 / 0 / 0 | 270 | 270 | 0 |
| Synthetic ordinary UDP on port 1434 | 1 | 1 | 0 / 0 / 0 | 0 | 0 | 0 |

Both Slammer signatures, GID 1, SID 2102003 rev 9 and SID 2102004 rev 8, matched frame 1 at `2003-10-10T22:02:49.239104Z` and correlated with the same UDP flow. Public destination addresses fall within the offline profile's monitored scope. The synthetic control sent harmless telemetry to UDP destination port 1434 and triggered neither signature. [Wireshark sample provenance](https://wiki.wireshark.org/SampleCaptures#viruses-and-worms)

The 42 set6 alerts correlated with 17 distinct flows. There were 30 ET MALWARE LokiBot matches, four ET informational or exploit-related matches and eight Suricata HTTP anomaly matches. All other 21 flows had no combined finding at any released model's default threshold. The paired checks compared timestamps, endpoint addresses and ports, protocols, packet numbers, GID/SID/revisions and alert messages after excluding Suricata's process-specific flow identifier. Every alert correlated to a unique flow with the expected tuple and packet span. Individual matches can include policy and anomaly evidence. The capture has no independently verified per-flow labels. [Bootcamp sample provenance](https://github.com/mchow01/Bootcamp/blob/master/set6.pcap)

For the HTTP controls, every Suricata alert used its TCPv4 invalid-checksum event (SID 2200074), which can result from capture before NIC checksum offload. The journal preserves this evidence, including the source rule and packet. The combined total excludes the documented checksum diagnostic SIDs 2200073 through 2200079 from the Suricata decoder rules. Random Forest independently flagged one HTTP flow. The checked benign controls and the supplied positive examples are compatibility checks. They do not estimate a population false-positive rate or improve the shipped ML benchmarks. The independent IoT-23 labeled comparison still uses the earlier rules and any-alert policy. [Earlier labeled replay and methodology](GENERALIZATION.md) · [Decoder rule definitions](https://github.com/OISF/suricata/blob/suricata-8.0.8/rules/decoder-events.rules) · [Benign HTTP samples](https://wiki.wireshark.org/SampleCaptures#hypertext-transport-protocol-http) · [DNS control source](https://github.com/the-tcpdump-group/tcpdump/blob/master/tests/dns_udp.pcap)

## Reproduce the replay

Run `./scripts/setup.sh`. Keep public captures in an untracked directory. Set the two environment variables to the paths of the corresponding original PCAPs from the source pages above.

```bash
export CS565_SLAMMER_TEST_PCAP="$HOME/Downloads/slammer.pcap"
export CS565_SET6_TEST_PCAP="$HOME/Downloads/set6.pcap"
.venv/bin/python -m network_forensics.forensics.local_setup check
.venv/bin/python -m pytest -q tests/integration/test_signature_workflow.py

model=models/release/grouped/hist_gradient_boosting.joblib
for capture in "$CS565_SLAMMER_TEST_PCAP" "$CS565_SET6_TEST_PCAP"; do
  .venv/bin/cs565-forensics analyze --signatures --capture "$capture" \
    --model "$model" --output ".runtime/replay/$(basename "$capture" .pcap)"
done
```

The integration suite also runs Suricata independently and compares its EVE alert records with the application's JSON export. Rules change over time, so preserve the version and hashes alongside a reported run. Use a network-specific YAML override when investigating direction-dependent enterprise policy.
