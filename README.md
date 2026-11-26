# iptables & nftables Viewer for VS Code

Inspect `*.rules`, `rules.v4`, `rules.v6`, `*.iptables`, `*.nft` and `nftables.conf` firewall files in VS Code without root privileges or network calls. Production Linux firewall dumps mix filter, NAT and mangle tables across hundreds of lines where permissive default policies, wide-open SSH or database ports, and shadowed rules are easy to miss as raw text. This extension parses iptables and nftables rule sets locally in plain JavaScript with zero shell or cloud calls.

![iptables & nftables Viewer showing tables, chains, port and CIDR filters, shadowed rules and static security findings](images/screenshot.png)

## What it opens

- `*.rules`, `rules.v4`, `rules.v6`, `*.iptables`, `*.nft` and `nftables.conf` files.
- Any open firewall rules file via the Command Palette or Explorer context menu (Open in iptables & nftables Viewer).
- Nothing to install, no root access needed, no network or cloud calls.

## The free part

- Table, chain and rule explorer: breaks down `filter`, `nat`, `mangle`, `raw` and `inet` tables across `INPUT`, `OUTPUT`, `FORWARD`, `PREROUTING` and `POSTROUTING` chains in one filterable grid.
- Port, CIDR and protocol filter: filter rules by port number, source or destination subnet, protocol (`tcp`, `udp`, `icmp`), target (`ACCEPT`, `DROP`, `REJECT`, `MASQUERADE`) or comment.
- Shadowed and unreachable rule detector: flags rules hidden behind an earlier broader match or placed after an unconditional `DROP` or `REJECT`.
- Static security findings: highlights `ACCEPT` default policy on `INPUT`, `0.0.0.0/0` exposure on SSH or database ports (22, 3306, 5432, 6379, 27017, 3389), and missing `ESTABLISHED,RELATED` stateful rules.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown firewall policy and exposure audit for one file or a folder, compare two iptables or nftables rule files in Markdown for policy and exposure changes, or export a CSV chain and port inventory plus Markdown summary locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Reading a 400-line `rules.v4` or `nftables.conf` file as plain text hides whether a late `DROP` rule is already shadowed by an earlier `ACCEPT` or whether `INPUT` defaults to `ACCEPT`. A local viewer puts chains, exposed ports, shadowed rules and static findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-iptables-viewer/](https://vscode.zovo.one/extensions/zovo-iptables-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
