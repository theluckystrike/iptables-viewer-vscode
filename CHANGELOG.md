# Changelog

## 0.1.0

- First release: `*.rules`, `rules.v4`, `rules.v6`, `*.iptables`, `*.nft` and `nftables.conf` in a read-only offline viewer, parsed locally with plain JavaScript and zero root, shell or cloud calls.
- Table, chain and rule explorer with port, CIDR and protocol filters, shadowed and unreachable rule detection, and static security findings (`ACCEPT` default policy on `INPUT`, `0.0.0.0/0` SSH/DB ports, missing `ESTABLISHED,RELATED` rule).
- Zovo Pro tools with 1 free try each: Markdown firewall policy and exposure audit, two-file iptables/nftables Markdown diff, and CSV chain and port inventory plus Markdown summary export. Get Zovo Pro first shows what Pro includes and the tries left, in an editor tab.
