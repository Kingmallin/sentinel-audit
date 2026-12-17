# Legal Notice & Acceptable Use Policy

**Sentinel Audit (`sentinel-audit/sentinel-audit`)** is a defensive security auditing tool built to help developers, maintainers, and authorized security teams discover and fix vulnerabilities in their own applications.

## 1. Authorized Use Only

By downloading, installing, or using this software, you agree that you will **ONLY** use Sentinel Audit against source code, domains, applications, APIs, servers, or networks that:

1. **You personally own**, or
2. **You have explicit, prior written authorization and consent** from the legal owner to scan and test (for example, as an employee, contractor, or participant within the explicit written scope of a bug bounty or penetration-testing agreement).

You **MUST NOT** use Sentinel Audit to:
- Scan, probe, crawl, enumerate, or discover vulnerabilities in any third-party website, live domain, API, or infrastructure without explicit prior written permission;
- Exploit any vulnerability or gain unauthorized access to any system, account, or data;
- Disrupt, degrade, or interfere with the availability of any service or network; or
- Violate any applicable local, national, or international law, including (without limitation) the **UK Computer Misuse Act 1990**, the **US Computer Fraud and Abuse Act (CFAA)**, the **EU Directive 2013/40/EU on attacks against information systems**, or equivalent computer-crime legislation in your jurisdiction.

## 2. Live URL (DAST) Safeguard

To help prevent accidental or unauthorized scanning of external hosts, Sentinel Audit's live HTTP scanner (`--url` / live URL arguments) **blocks scans against non-localhost domains by default** unless you explicitly confirm authorization via:
- the `--authorized` CLI flag, or
- `"live": { "authorized": true }` in your project configuration (`sentinel.json` / `config/sentinel.php`).

Passing `--authorized` or enabling `live.authorized` constitutes your explicit affirmation that you own the target system or hold prior written consent to audit it.

## 3. Disclaimer of Liability & Assumption of Risk

- **No Warranty:** Sentinel Audit is provided **"AS IS"**, without warranty of any kind, express or implied, as detailed in the [MIT License](LICENSE). Static and dynamic security scanners cannot guarantee the absence of all vulnerabilities and may produce false positives or false negatives.
- **Sole Responsibility:** You are solely responsible for ensuring that your use of Sentinel Audit complies with all applicable laws, contracts, terms of service, and organizational policies.
- **No Liability for Misuse:** The authors, maintainers, and contributors of Sentinel Audit accept **no liability** for any damage, legal action, service disruption, data loss, or unlawful conduct resulting from the authorized or unauthorized use or misuse of this software.

## 4. Software License

The source code of Sentinel Audit is licensed under the **[MIT License](LICENSE)**. Nothing in this Acceptable Use Policy grants permission to break the law or test systems without authorization.
