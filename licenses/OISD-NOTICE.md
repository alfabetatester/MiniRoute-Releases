# OISD Big: source and license

The advertising/tracking blocklist in the SmartDNS preview policy is derived from **oisd big**, maintained by **Stephan van Ruth**.

- Official project: https://github.com/sjhgvr/oisd
- Source list (Adblock Plus syntax): https://raw.githubusercontent.com/sjhgvr/oisd/main/abp_big.txt
- Official license: https://github.com/sjhgvr/oisd/blob/main/LICENSE
- Full license text included here: [GNU General Public License, version 3](OISD-LICENSE.txt).

MiniRoute's policy builder extracts the domain rules, normalizes their names, removes duplicate rules and sorts them, then combines them with separate SmartDNS data. Comments are represented by this notice and the original source URLs rather than duplicated on every rule. This is a modified/repackaged list, not an official OISD distribution. Initial preview preparation: 25 December 2026.

The original list and its upstream license are available from the source links above. The corresponding transformation is in [prepare_smartdns.py](https://github.com/alfabetatester/MiniRoute-Releases/blob/main/smartdns-tools/prepare_smartdns.py). OISD Big is not a MiniRoute-authored list. No additional restrictions on redistribution of the OISD list are imposed here.
